"""An operator must be able to see what an approval authorizes.

Finding (2026-12-30): the only approval read route omitted the payload and
constraints, so a human approved an ``action`` name without the amount or the
recipient; the proposing agent also chose the validity window with no ceiling,
and approval decisions were not recorded in the audit chain.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gateway.governance_api import mount_approval_routes, mount_mandate_routes
from gateway.governance_service import GovernanceService
from gateway.trust import TrustSet
from tests._agent_credentials import registry, shared_tenant_key
from mcc_core import (
    ApprovalConfigError,
    ApprovalReviewError,
    ApprovalService,
    ApprovalTTLError,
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
    approval_max_ttl_from_env,
    approval_require_review_from_env,
)

run = asyncio.run
POLICY = "sha256:p"
# V05 (part 2): approvals are requested and executed with agent/x's own
# registered credential; the mount's shared tenant key grants no identity.
AGENT = {"x-api-key": "agent-key"}
AGENT_CREDS = registry("pilot", {"agent/x": "agent-key"})
OP = {"x-operator-key": "op-key"}
PAYMENT = {"source": "acct-1", "beneficiary_id": "attacker-acct",
           "amount": 1000000.0, "currency": "EUR"}


class Stack:
    def __init__(self, **approval_kw):
        approver = SigningKey.generate("apr-1")
        trust = TrustSet()
        trust.add_runtime_issuer("mcc/approvals", approver.kid, approver.public_key())
        dk = SigningKey.generate("dk")
        self.audit = AuditLog(str(Path(tempfile.mkdtemp(prefix="mcc-review-")) / "a.jsonl"))
        self.registry = InMemoryApprovalRegistry()
        approval_kw.setdefault("audit", self.audit)
        self.approvals = ApprovalService(self.registry, approver, **approval_kw)
        revocation = InMemoryRevocationRegistry()
        coord = EnforcementCoordinator(
            gate=ExecutionGate(trusted_keys={dk.kid: dk.public_key()}, audience="gate",
                               nonce_registry=InMemoryNonceRegistry(), policy_hash=POLICY),
            idempotency=InMemoryIdempotencyRegistry(), velocity=InMemoryVelocityRegistry(),
            audit=self.audit, profiles=ProfileRegistry.default_pilot(),
            revocation_registry=revocation, approvals=self.approvals)
        self.calls = []

        async def upstream(action, payload):
            self.calls.append((action, payload))
            return {"ok": True}

        svc = GovernanceService(
            engine=DecisionEngine(signing_key=dk, issuer="mcc", audience="gate",
                                  policy_id="p", policy_hash=POLICY, token_ttl_seconds=60),
            coordinator=coord, trust_set=trust, revocation_registry=revocation,
            approvals=self.approvals, upstream=upstream, policy_hash=POLICY)
        app = FastAPI()
        mount_mandate_routes(app, svc, api_key=shared_tenant_key("agent-key"),
                             operator_key="op-key", agent_credentials=AGENT_CREDS)
        mount_approval_routes(app, svc, api_key=shared_tenant_key("agent-key"),
                             operator_key="op-key", agent_credentials=AGENT_CREDS)
        self.http = TestClient(app)

    def create(self, **kw):
        body = {"actor": "agent/x", "action": "send_payment", "resource": "acct-1",
                "payload": PAYMENT, **kw}
        return self.http.post("/approvals", headers=AGENT, json=body)

    def rid(self, **kw):
        r = self.create(**kw)
        assert r.status_code == 200, r.text
        return r.json()["request_id"]

    def review(self, rid, headers=OP):
        return self.http.get(f"/approvals/{rid}/review", headers=headers)

    def approve(self, rid, digest=None):
        body = {} if digest is None else {"review_digest": digest}
        return self.http.post(f"/approvals/{rid}/approve", headers=OP, json=body)

    def state(self, rid):
        return self.http.get(f"/approvals/{rid}", headers=AGENT).json()["state"]

    def execute(self, rid, mandate):
        return self.http.post(f"/approvals/{rid}/execute", headers=AGENT, json={
            "mandate": mandate, "actor": "agent/x", "action": "send_payment",
            "resource": "acct-1", "context": PAYMENT, "idempotency_key": rid}).json()

    def decisions(self):
        path = Path(self.audit.path)
        lines = path.read_text().splitlines() if path.exists() else []
        return [e for e in map(json.loads, lines) if e.get("kind") == "approval_decision"]


# ---- the operator sees the operation; the agent key does not get it ----

def test_review_shows_amount_recipient_constraints_and_expiry():
    s = Stack()
    view = s.review(s.rid(constraints={"max_amount": 2000000})).json()
    assert view["payload"] == PAYMENT
    assert view["constraints"] == {"max_amount": 2000000}
    assert view["policy_hash"] == POLICY
    assert view["state"] == "PENDING"
    assert view["expires_at"] > view["created_at"]
    assert view["review_digest"].startswith("sha256:")


@pytest.mark.parametrize("headers", [AGENT, {}, {"x-operator-key": "agent-key"}])
def test_review_requires_the_operator_credential(headers):
    s = Stack()
    r = s.review(s.rid(), headers=headers)
    assert r.status_code == 403
    assert "attacker-acct" not in r.text


def test_agent_status_view_still_omits_the_payload():
    s = Stack()
    r = s.http.get(f"/approvals/{s.rid()}", headers=AGENT)
    assert "payload" not in r.json() and "attacker-acct" not in r.text


def test_review_of_unknown_request_is_404():
    assert Stack().review("req-nope").status_code == 404


# ---- approval is tied to what was shown ----

def test_required_review_blocks_blind_approval_then_reviewed_one_executes_once():
    s = Stack(require_review=True)
    rid = s.rid()
    blind = s.approve(rid)
    assert blind.status_code == 409 and "REVIEW_DIGEST_REQUIRED" in blind.json()["detail"]
    # A client that sends no body at all is refused the same way.
    assert s.http.post(f"/approvals/{rid}/approve", headers=OP).status_code == 409
    assert s.state(rid) == "PENDING" and s.decisions() == []

    ok = s.approve(rid, s.review(rid).json()["review_digest"])
    assert ok.status_code == 200
    assert s.execute(rid, ok.json()["mandate"])["status"] == "EXECUTED"
    assert len(s.calls) == 1


@pytest.mark.parametrize("require", [True, False])
def test_digest_of_another_request_is_refused_even_when_review_is_optional(require):
    s = Stack(require_review=require)
    small = s.rid(payload={**PAYMENT, "amount": 1.0, "beneficiary_id": "vendor"})
    large = s.rid()
    r = s.approve(large, s.review(small).json()["review_digest"])
    assert r.status_code == 409 and "REVIEW_DIGEST_MISMATCH" in r.json()["detail"]
    assert s.state(large) == "PENDING" and s.calls == []


@pytest.mark.parametrize("field,value", [
    ("actor", "agent/y"), ("action", "refund"), ("resource", "acct-2"),
    ("tenant_id", "other"), ("transaction_id", "t2"), ("policy_hash", "sha256:q"),
    ("payload", {"amount": 2}), ("constraints", {"max_amount": 1}),
    ("expires_at", 9999999999),
])
def test_every_authority_bearing_field_changes_the_digest(field, value):
    s = Stack()
    rid = s.rid()
    before = s.review(rid).json()["review_digest"]
    setattr(s.registry._records[rid], field, value)
    assert s.review(rid).json()["review_digest"] != before


def test_stored_payload_that_does_not_match_its_hash_is_not_approvable():
    s = Stack()
    rid = s.rid()
    s.registry._records[rid].payload["amount"] = 1.0  # shown != bound
    assert s.approve(rid, s.review(rid).json()["review_digest"]).status_code == 409
    assert s.state(rid) == "PENDING"


def test_caller_and_reviewer_cannot_mutate_the_stored_operation():
    s = Stack()

    async def scenario():
        payload = {"nested": {"amount": 1}}
        rid = await s.approvals.request(actor="a", action="op", payload=payload)
        payload["nested"]["amount"] = 999
        view = await s.approvals.review(rid)
        view["payload"]["nested"]["amount"] = 777
        return await s.approvals.review(rid)

    assert run(scenario())["payload"] == {"nested": {"amount": 1}}


# ---- the requester does not choose the terms ----

def test_ttl_above_the_ceiling_is_rejected_not_clamped():
    s = Stack(max_ttl_seconds=600)
    r = s.create(ttl_seconds=601)
    assert r.status_code == 422 and "INVALID_TTL" in r.text
    assert s.registry._records == {}
    view = s.review(s.rid(ttl_seconds=600)).json()
    assert view["expires_at"] - view["created_at"] == 600


def test_ten_year_ttl_is_rejected_by_default():
    assert Stack().create(ttl_seconds=315360000).status_code == 422


@pytest.mark.parametrize("ttl", [0, -1, True, 1.5, "60"])
def test_service_rejects_unusable_ttl(ttl):
    with pytest.raises(ApprovalTTLError):
        run(Stack().approvals.request(actor="a", action="op", ttl_seconds=ttl))


def test_default_ttl_never_exceeds_the_ceiling():
    view = Stack(max_ttl_seconds=60)
    v = view.review(view.rid()).json()
    assert v["expires_at"] - v["created_at"] == 60


def test_omitted_policy_hash_is_bound_to_the_current_policy():
    s = Stack()
    assert s.approve(s.rid()).json()["mandate"]["policy_hash"] == POLICY


# ---- decisions are in the audit chain ----

def test_decisions_are_audited_without_the_raw_payload():
    s = Stack()
    a, b, c = s.rid(), s.rid(), s.rid()
    digest = s.review(a).json()["review_digest"]
    s.approve(a, digest)
    s.http.post(f"/approvals/{b}/deny", headers=OP)
    s.http.post(f"/approvals/{c}/invalidate", headers=OP)
    got = s.decisions()
    assert [(e["decision"], e["approval_id"]) for e in got] == [
        ("APPROVE_AUTHORIZED", a), ("DENIED", b), ("INVALIDATED", c)]
    assert got[0]["review_digest"] == digest and got[0]["review_acknowledged"] is True
    assert "attacker-acct" not in Path(s.audit.path).read_text()
    assert AuditLog.verify_chain(s.audit.path)


def test_unacknowledged_approval_is_visible_in_the_audit_chain():
    s = Stack()
    s.approve(s.rid())
    assert s.decisions()[0]["review_acknowledged"] is False


class _BrokenAudit:
    def append(self, record):
        raise OSError("disk full")


def test_unwritable_audit_blocks_approve_but_not_deny():
    s = Stack(audit=_BrokenAudit())
    rid = s.rid()
    assert s.approve(rid).status_code == 409
    assert s.state(rid) == "PENDING"
    assert s.http.post(f"/approvals/{rid}/deny", headers=OP).status_code == 200


# ---- configuration fails closed ----

def test_enforcement_mode_requires_review_unless_a_policy_decides():
    enf = {"MCC_DEPLOYMENT_MODE": "enforcement"}
    assert approval_require_review_from_env({}) is False
    assert approval_require_review_from_env(enf) is True
    assert approval_require_review_from_env(enf, has_authority_policy=True) is False
    assert approval_require_review_from_env({"MCC_APPROVAL_REQUIRE_REVIEW": "1"}) is True
    with pytest.raises(ApprovalConfigError):
        approval_require_review_from_env({**enf, "MCC_APPROVAL_REQUIRE_REVIEW": "0"})
    with pytest.raises(ApprovalConfigError):
        approval_require_review_from_env({"MCC_APPROVAL_REQUIRE_REVIEW": "maybe"})


@pytest.mark.parametrize("raw", ["0", "-5", "inf", "none", "1.5"])
def test_unusable_ttl_ceiling_refuses_startup(raw):
    with pytest.raises(ApprovalConfigError):
        approval_max_ttl_from_env({"MCC_APPROVAL_MAX_TTL_SECONDS": raw})


def test_direct_service_call_raises_a_typed_error():
    s = Stack(require_review=True)

    async def scenario():
        rid = await s.approvals.request(actor="a", action="op")
        await s.approvals.approve(rid)

    with pytest.raises(ApprovalReviewError) as exc:
        run(scenario())
    assert exc.value.code == "REVIEW_DIGEST_REQUIRED"
    assert s.decisions() == []


# ---- the egress proxy exposes the same boundary ----

def test_egress_review_shows_destination_and_binds_approval():
    from tests._egress_harness import EgressHarness

    hz = EgressHarness(require_consensus=False)
    r = hz.post(method="POST", url=hz.url("/charge"), body={"amount": 10},
                actor="agent/intern", transaction_id="rv-1", idempotency_key="rv-1")
    rid = r.json()["approval_request_id"]
    path = f"/v1/approvals/{rid}"
    assert hz.client.get(path + "/review", headers=hz.H).status_code == 403
    view = hz.client.get(path + "/review", headers=OP).json()
    assert view["payload"]["path"] == "/charge" and view["payload"]["host"]
    assert view["payload"]["body.amount"] == 10
    bad = hz.client.post(path + "/approve", headers=OP, json={"review_digest": "sha256:0"})
    assert bad.status_code == 409 and bad.json()["reason"] == "REVIEW_DIGEST_MISMATCH"
    good = hz.client.post(path + "/approve", headers=OP,
                          json={"review_digest": view["review_digest"]})
    assert good.json()["approved"] is True
