"""A gateway refusal made before the coordinator leaves an audit record.

Red-team corpus, V10 ("Requests rejected before token issuance leave no audit
record"): out-of-scope actions, copied mandates and over-limit payments were
refused, but an auditor could not see that anybody had tried.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from gateway.governance_service import GovernanceService
from gateway.trust import TrustSet
from mcc_core import (
    ApprovalService,
    AuditLog,
    DecisionEngine,
    EnforcementCoordinator,
    ExecutionGate,
    InMemoryApprovalRegistry,
    InMemoryIdempotencyRegistry,
    InMemoryNonceRegistry,
    InMemoryRevocationRegistry,
    InMemoryVelocityRegistry,
    ProfileRegistry,
    SigningKey,
    hash_payload,
    issue_mandate,
)
from tests._agent_credentials import agent

run = asyncio.run
TENANT, BOT, OTHER = "tenant-1", "agent/payments-bot", "agent/other"
POLICY_HASH = "sha256:" + "0" * 64
SECRET = "Jane Doe, diagnosis F41"
CONTEXT = {"source": "acct-1", "beneficiary_id": "vendor-1", "amount": 100, "currency": "eur"}


class Stack:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.issuer = SigningKey.generate("iss")
        key, approver = SigningKey.generate("gw"), SigningKey.generate("approver")
        trust = TrustSet()
        trust.add_runtime_issuer("issuer-1", self.issuer.kid, self.issuer.public_key())
        self.audit = AuditLog(str(path))
        profiles = ProfileRegistry.default_pilot()
        self.calls = []

        async def upstream(action, payload):
            self.calls.append(payload)
            return {"ok": True}

        self.service = GovernanceService(
            engine=DecisionEngine(signing_key=key, issuer="mcc", audience="gw", policy_id="p",
                                  policy_hash=POLICY_HASH),
            coordinator=EnforcementCoordinator(
                gate=ExecutionGate(trusted_keys={key.kid: key.public_key()}, audience="gw",
                                   nonce_registry=InMemoryNonceRegistry(),
                                   policy_hash=POLICY_HASH),
                idempotency=InMemoryIdempotencyRegistry(), velocity=InMemoryVelocityRegistry(),
                audit=self.audit, profiles=profiles),
            trust_set=trust, revocation_registry=InMemoryRevocationRegistry(),
            approvals=ApprovalService(InMemoryApprovalRegistry(), approver),
            profiles=profiles, upstream=upstream, policy_hash=POLICY_HASH)

    def mandate(self, **over):
        return issue_mandate(self.issuer, **{**dict(
            issuer="issuer-1", subject=BOT, action_scope=["send_payment"],
            policy_hash=POLICY_HASH, resource_scope=["vendor-1"], constraints={}, not_before=1, not_after=4_000_000_000,
            tenant_id=TENANT), **over})

    def execute(self, mandate=None, **over):
        kw = dict(actor=BOT, action="send_payment", resource="vendor-1", context=dict(CONTEXT),
                  transaction_id="tx-1", idempotency_key="op-1", tenant_id=TENANT)
        kw.update(over)
        kw.setdefault("agent", agent(TENANT, kw["actor"]))
        return run(self.service.execute_with_mandate(mandate=mandate or self.mandate(), **kw))

    def records(self):
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text().splitlines() if x.strip()]


@pytest.fixture
def stack(tmp_path):
    return Stack(tmp_path / "audit.jsonl")


@pytest.mark.parametrize("mandate,over", [
    ({}, {"action": "wire_swift"}),
    ({}, {"resource": "vendor-2"}),
    ({"subject": OTHER}, {}),
    ({"tenant_id": "tenant-2"}, {}),
    ({"not_after": 2}, {}),
    ({"constraints": {"allowed_currency": ["USD"]}}, {}),
    ({}, {"context": {**CONTEXT, "amount": SECRET}}),
    ({}, {"idempotency_key": None}),
], ids=["action", "resource", "copied-mandate", "other-tenant", "expired", "constraint",
        "profile", "no-idempotency-key"])
def test_a_refusal_before_the_coordinator_is_recorded(stack, mandate, over):
    m = stack.mandate(**mandate)
    out = stack.execute(m, **over)
    assert out.status == "BLOCKED" and stack.calls == []
    records = stack.records()
    assert len(records) == 1
    r = records[0]
    assert r["kind"] == "execution_refused" and r["authority"] == "mandate"
    assert (r["actor_id"], r["tenant_id"], r["transaction_id"]) == (BOT, TENANT, "tx-1")
    assert r["action"] == over.get("action", "send_payment")
    assert r["authority_id"] == m["mandate_id"] and r["policy_hash"] == POLICY_HASH
    assert r["context_hash"] == hash_payload(over.get("context", CONTEXT))
    assert r["reason_code"] and out.audit_ref == r["hash"]
    assert AuditLog.verify_chain(str(stack.path))


def test_no_raw_request_value_reaches_the_chain(stack):
    stack.execute(context={**CONTEXT, "amount": SECRET, "note": SECRET})
    stack.execute(stack.mandate(constraints={"allowed_currency": ["USD"]}),
                  context={**CONTEXT, "currency": SECRET})
    stack.execute(action=f"send\n{SECRET}")
    assert len(stack.records()) == 3
    assert stack.records()[-1]["reason_code"] == "INVALID_ACTION_NAME"
    assert stack.records()[-1]["action"] is None
    text = stack.path.read_text()
    assert "Jane" not in text and "F41" not in text


def test_a_caller_that_is_not_the_named_agent_is_not_recorded(stack):
    """The documented identity contract: refused before any governance state."""
    assert stack.execute(agent=None).status == "BLOCKED"
    assert stack.execute(agent=agent(TENANT, OTHER)).status == "BLOCKED"
    assert stack.records() == []


def test_consensus_refusals_are_recorded(stack):
    out = run(stack.service.execute_with_consensus(
        votes=[], actor=BOT, action="send_payment", resource="vendor-1", context=dict(CONTEXT),
        idempotency_key="op-1", tenant_id=TENANT, agent=agent(TENANT, BOT)))
    assert out.status == "BLOCKED"
    assert [r["authority"] for r in stack.records()] == ["consensus"]


def test_executed_and_coordinator_refused_requests_are_not_recorded_as_refusals(stack):
    assert stack.execute().status == "EXECUTED"
    assert stack.execute().status == "BLOCKED"          # same idempotency key: the coordinator
    assert len(stack.calls) == 1
    assert "execution_refused" not in [r["kind"] for r in stack.records()]


def test_a_refusal_stands_when_the_audit_log_is_unwritable(stack, monkeypatch):
    def broken(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(stack.audit, "append", broken)
    out = stack.execute(action="wire_swift")
    assert out.status == "BLOCKED" and out.audit_ref is None and stack.calls == []
