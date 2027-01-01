"""Every egress decision leaves a record in the audit chain, executed or not.

Before this change the chain held only what reached the EnforcementCoordinator.
A policy DENY, an ESCALATE, a CONSTRAIN waiting for fresh consensus and an
SSRF refusal left nothing there: an agent probing the limits was invisible to
an auditor.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from egress_proxy.app import EgressService
from egress_proxy.config import EgressSettings
from egress_proxy.models import HTTPExecuteRequest, Outcome
from egress_proxy.runtime import EgressRuntime
from mcc_core import AuditLog

run = asyncio.run
SECRET = "Jane Doe, diagnosis F41"
# A literal public address: submission-time validation needs no DNS. Nothing
# connects to it, the executor is replaced below.
HOST = "93.184.216.34"


@pytest.fixture
def service(tmp_path):
    settings = EgressSettings(
        mcc_env="dev", api_key="agent-key", operator_api_key="op-key",
        allowed_hosts=HOST, allowed_methods="get,post", max_amount=5000,
        audit_log_path=str(tmp_path / "audit.jsonl"))
    rt = EgressRuntime(settings, env={})
    calls = []

    async def execute(action, payload, **_kw):
        calls.append(payload)
        return {"upstream_status": 200}

    rt.executor.execute = execute
    svc = EgressService(rt)
    svc.calls = calls
    return svc


def _records(svc):
    path = Path(svc.settings.audit_log_path)
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []


def _request(**over):
    base = dict(method="POST", url=f"https://{HOST}/charge", body={"amount": 100},
                actor="agent/egress", resource="acct-1", transaction_id="t1",
                idempotency_key="i1", correlation_id="corr-1")
    return HTTPExecuteRequest(**{**base, **over})


def _handle(svc, **over):
    return run(svc.handle(_request(**over)))


@pytest.mark.parametrize("over,outcome,decision", [
    (dict(method="DELETE"), Outcome.DENY, "DENY"),
    (dict(body={"amount": -5}), Outcome.DENY, "DENY"),
    (dict(actor="agent/intern"), Outcome.ESCALATE, "ESCALATE"),
], ids=["method", "negative-amount", "no-mandate"])
def test_a_decision_that_executes_nothing_is_recorded(service, over, outcome, decision):
    resp, _ = _handle(service, **over)
    assert resp.outcome == outcome and not resp.executed and service.calls == []
    records = _records(service)
    assert len(records) == 1
    r = records[0]
    assert r["kind"] == "decision_not_executed" and r["decision"] == decision
    assert r["actor_id"] == over.get("actor", "agent/egress")
    assert r["host"] == HOST and r["method"] == over.get("method", "POST")
    assert (r["resource_id"], r["transaction_id"], r["idempotency_key"], r["correlation_id"]) == (
        "acct-1", "t1", "i1", "corr-1")
    assert r["payload_hash"] == resp.action_hash and r["policy_hash"] == service.rt.policy_hash
    assert r["error_code"]
    if outcome == Outcome.DENY:
        assert resp.audit_ref == r["hash"]          # the caller can point at the record
    assert AuditLog.verify_chain(service.settings.audit_log_path)


@pytest.mark.parametrize("url,code", [
    ("https://evil.example/charge", "SSRF_DENIED"),
    (f"https://user:pass@{HOST}/charge", "INVALID_REQUEST"),
], ids=["host-not-allowed", "embedded-credentials"])
def test_a_request_refused_before_policy_is_recorded(service, url, code):
    resp, status = _handle(service, url=url)
    assert status == 400 and resp.outcome == Outcome.INVALID_REQUEST and service.calls == []
    records = _records(service)
    assert len(records) == 1 and records[0]["kind"] == "egress_request_refused"
    assert records[0]["error_code"] == code and records[0]["actor_id"] == "agent/egress"
    assert records[0]["host"] in ("evil.example", HOST)
    assert "pass" not in json.dumps(records)


def test_no_raw_request_value_reaches_the_chain(service):
    # Path, query, body and header values, in requests that end in each refusal.
    for over in (dict(method="DELETE"), dict(actor="agent/intern"), dict(body={"amount": SECRET}),
                 dict(url="https://evil.example/patients/F41?q=diagnosis")):
        merged = {"url": f"https://{HOST}/patients/F41?q=diagnosis",
                  "body": {"amount": 100, "note": SECRET}, "headers": {"accept": SECRET}, **over}
        assert not _handle(service, **merged)[0].executed
    text = Path(service.settings.audit_log_path).read_text()
    assert len(_records(service)) == 4
    for leaked in (SECRET, "Jane", "F41", "diagnosis", "patients"):
        assert leaked not in text


def test_an_executed_request_is_not_recorded_as_refused(service):
    resp, _ = _handle(service)
    assert resp.outcome == Outcome.ALLOW and len(service.calls) == 1
    kinds = [r["kind"] for r in _records(service)]
    assert "pre_actuation" in kinds
    assert "decision_not_executed" not in kinds and "egress_request_refused" not in kinds


def test_a_coordinator_refusal_is_not_recorded_twice(service):
    _handle(service)
    before = len(_records(service))
    resp, _ = _handle(service)                      # same idempotency key
    assert not resp.executed and len(service.calls) == 1
    assert "decision_not_executed" not in [r["kind"] for r in _records(service)[before:]]


def _break_audit(svc, monkeypatch):
    def broken(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(svc.rt.client.audit, "append", broken)


def test_deny_stays_deny_when_the_audit_log_is_unwritable(service, monkeypatch):
    _break_audit(service, monkeypatch)
    assert _handle(service, method="DELETE")[0].outcome == Outcome.DENY
    assert _handle(service, url="https://evil.example/x")[0].outcome == Outcome.INVALID_REQUEST
    assert service.calls == []


def test_escalate_opens_no_approval_when_the_audit_log_is_unwritable(service, monkeypatch):
    """An ESCALATE lets the operation continue, so it must not go unrecorded."""
    opened = []

    async def request_approval(p):
        opened.append(p)
        return "approval-1"

    monkeypatch.setattr(service.rt.client, "request_approval", request_approval)
    assert _handle(service, actor="agent/intern")[0].approval_request_id == "approval-1"
    _break_audit(service, monkeypatch)
    resp, status = _handle(service, actor="agent/intern", idempotency_key="i2")
    assert status == 503 and resp.approval_request_id is None and len(opened) == 1


def test_constrain_waiting_for_fresh_consensus_is_recorded(tmp_path):
    from examples.governed_agent.agent import Agent
    from examples.governed_agent.mcc_client import GovernedMCCClient, default_demo_authority
    from mcc_core import SigningKey

    path = tmp_path / "audit.jsonl"
    client = GovernedMCCClient(
        executor=None, authority=default_demo_authority(), audit_path=str(path), consensus_required=True, consensus_threshold=1,
        trusted_evaluators={"ev": SigningKey.generate("ev").public_key()})
    p = Agent("agent/ops").propose(
        "transfer_resource", resource="r", payload={"amount": 9000}, transaction_id="t",
        idempotency_key="i", correlation_id="c")
    result = run(client.submit(p, challenge=object(), votes=[{}]))
    assert result.status == "RECONSENSUS_REQUIRED"
    record = json.loads(path.read_text())
    assert (record["decision"], record["status"]) == ("CONSTRAIN", "RECONSENSUS_REQUIRED")
    assert result.audit_ref == record["hash"]
