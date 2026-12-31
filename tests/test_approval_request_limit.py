"""One agent can open only a limited number of approval requests per window.

Before this change an agent could bury a human approver under requests.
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
from mcc_core import (
    ApprovalConfigError,
    ApprovalLimitUnavailable,
    ApprovalRequestLimitError,
    ApprovalService,
    AuditLog,
    InMemoryApprovalRegistry,
    InMemoryVelocityRegistry,
    SigningKey,
    Verdict,
    approval_request_limit_from_env,
)
from mcc_core.approvals import approval_request_limit
from mcc_core.velocity import VelocityOutcome
from tests.test_approval_operator_review import Stack

run = asyncio.run
LIMIT = 3
HOST = "93.184.216.34"


class MovableRegistry(InMemoryVelocityRegistry):
    now = 1000.0

    async def reserve(self, limit, descriptor, *, now=None):
        return await super().reserve(limit, descriptor, now=self.now)


class DownRegistry:
    async def reserve(self, *_a, **_k):
        return VelocityOutcome(Verdict.DENY, "velocity registry unavailable", reserved=False)


def _service(tmp_path=None, registry=None, limit=LIMIT):
    audit = AuditLog(str(tmp_path / "a.jsonl")) if tmp_path else None
    return ApprovalService(
        InMemoryApprovalRegistry(), SigningKey.generate("k"), audit=audit,
        request_limit=approval_request_limit(limit, 600) if limit else None,
        request_limit_registry=registry or MovableRegistry())


async def _open(svc, actor="agent/x", tenant="t1"):
    try:
        return await svc.request(actor=actor, action="pay", tenant_id=tenant)
    except ApprovalRequestLimitError:
        return None


def test_no_request_is_created_above_the_limit():
    svc = _service()

    async def go():
        return [await _open(svc) for _ in range(LIMIT + 4)]

    ids = run(go())
    assert all(ids[:LIMIT]) and ids[LIMIT:] == [None] * 4
    assert len(svc.registry._records) == LIMIT


def test_without_the_limit_the_approver_can_be_flooded():
    svc = _service(limit=None)

    async def go():
        return [await _open(svc) for _ in range(200)]

    assert all(run(go()))


def test_concurrent_requests_cannot_exceed_the_limit():
    svc = _service()

    async def go():
        return await asyncio.gather(*(_open(svc) for _ in range(40)))

    assert sum(x is not None for x in run(go())) == LIMIT


def test_the_limit_is_per_agent_and_tenant():
    svc = _service()

    async def go():
        for _ in range(LIMIT + 1):
            last = await _open(svc)
        return last, await _open(svc, actor="agent/y"), await _open(svc, tenant="t2")

    last, other_agent, other_tenant = run(go())
    assert last is None and other_agent and other_tenant


def test_the_window_slides_and_each_window_leaves_one_record(tmp_path):
    reg = MovableRegistry()
    svc = _service(tmp_path, reg)

    async def go():
        for _ in range(LIMIT + 10):
            await _open(svc)
        reg.now += 599
        assert await _open(svc) is None
        reg.now += 2
        for _ in range(LIMIT):
            assert await _open(svc)
        assert await _open(svc) is None

    run(go())
    path = str(tmp_path / "a.jsonl")
    records = [json.loads(x) for x in Path(path).read_text().splitlines()]
    assert [r["kind"] for r in records] == ["approval_requests_limited"] * 2
    assert records[0]["actor_id"] == "agent/x" and records[0]["tenant_id"] == "t1"
    assert AuditLog.verify_chain(path)


def test_a_malformed_request_does_not_count():
    svc = _service()

    async def go():
        for _ in range(LIMIT * 2):
            with pytest.raises(ValueError):
                await svc.request(actor="agent/x", action="../evil", tenant_id="t1")
        return await _open(svc)

    assert run(go())


def test_an_unavailable_registry_creates_nothing():
    svc = _service(registry=DownRegistry())
    with pytest.raises(ApprovalLimitUnavailable):
        run(svc.request(actor="agent/x", action="pay"))
    assert svc.registry._records == {}


# ---- gateway route ----

def test_gateway_answers_429_and_an_open_request_still_works():
    s = Stack(request_limit=approval_request_limit(1, 600),
              request_limit_registry=InMemoryVelocityRegistry())
    rid = s.rid()
    r = s.create()
    assert r.status_code == 429 and "APPROVAL_LIMIT_EXCEEDED" in r.json()["detail"]
    assert r.headers["Retry-After"] == "600"
    assert s.approve(rid, s.review(rid).json()["review_digest"]).status_code == 200


def test_gateway_answers_503_when_the_limit_cannot_be_checked():
    s = Stack(request_limit=approval_request_limit(1, 600), request_limit_registry=DownRegistry())
    assert s.create().status_code == 503 and s.registry._records == {}


# ---- egress proxy ----

def test_the_egress_proxy_stops_opening_requests(tmp_path):
    settings = EgressSettings(
        mcc_env="dev", api_key="agent-key", operator_api_key="op-key", allowed_hosts=HOST,
        max_refusals=2, audit_log_path=str(tmp_path / "audit.jsonl"))
    svc = EgressService(EgressRuntime(settings, env={"MCC_APPROVAL_MAX_REQUESTS": str(LIMIT)}))

    async def go():
        return [await svc.handle(HTTPExecuteRequest(
            method="POST", url=f"https://{HOST}/charge", body={"amount": i}, actor="agent/intern",
            resource="acct-1", transaction_id=f"t{i}", idempotency_key=f"i{i}"))
            for i in range(LIMIT + 3)]

    answers = run(go())
    assert [r.outcome for r, _ in answers[:LIMIT]] == [Outcome.ESCALATE] * LIMIT
    # Two answers name the approval limit, then the refusal limit takes over.
    assert [(s, r.error_code) for r, s in answers[LIMIT:]] == [
        (429, "APPROVAL_LIMIT_EXCEEDED")] * 2 + [(429, "REFUSAL_LIMIT_EXCEEDED")]
    assert not any(r.executed for r, _ in answers)
    assert len(svc.rt.client.approvals.registry._records) == LIMIT


# ---- configuration ----

def test_the_limit_is_on_by_default_and_cannot_be_off_in_enforcement():
    default = approval_request_limit_from_env({})
    assert (default.max_count, default.window_seconds) == (30, 600)
    assert approval_request_limit_from_env({"MCC_APPROVAL_MAX_REQUESTS": "0"}) is None
    with pytest.raises(ApprovalConfigError):
        approval_request_limit_from_env(
            {"MCC_APPROVAL_MAX_REQUESTS": "0", "MCC_DEPLOYMENT_MODE": "enforcement"})


@pytest.mark.parametrize("name,raw", [
    ("MCC_APPROVAL_MAX_REQUESTS", "-1"), ("MCC_APPROVAL_MAX_REQUESTS", "many"),
    ("MCC_APPROVAL_REQUEST_WINDOW_SECONDS", "0")])
def test_an_unusable_setting_refuses_startup(name, raw):
    with pytest.raises(ApprovalConfigError):
        approval_request_limit_from_env({name: raw})


def test_a_limit_without_a_registry_is_refused():
    with pytest.raises(ApprovalConfigError):
        ApprovalService(InMemoryApprovalRegistry(), SigningKey.generate("k"),
                        request_limit=approval_request_limit(1, 60))


def test_the_gateway_builder_wires_the_limit(tmp_path):
    from gateway.governance_api import build_governance_service
    from mcc_core import DecisionEngine

    key = SigningKey.generate("dk")
    svc = build_governance_service(
        engine=DecisionEngine(signing_key=key, issuer="mcc", audience="g", policy_id="p",
                              policy_hash="sha256:p", token_ttl_seconds=60),
        signing_key=key, audit=AuditLog(str(tmp_path / "a.jsonl")), token_audience="g",
        policy_hash="sha256:p", env={"MCC_APPROVAL_MAX_REQUESTS": "7"})
    assert svc.approvals.request_limit.max_count == 7
