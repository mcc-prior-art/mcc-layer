"""A mandate grants exactly what it says: named resources, one policy version,
and no more in total than its amount bound.

Before this change an empty ``resource_scope`` meant every resource, a mandate
without a policy hash survived a policy change, a 5000 mandate paid 18000 in
four parts, and a null currency was executed as "NONE".
"""
from __future__ import annotations

import asyncio

import pytest

from mcc_core import MandateVerifier, VelocityLimit
from tests.test_gateway_refusal_audit import CONTEXT, POLICY_HASH, Stack

BOUND = {"max_amount": 5000}


@pytest.fixture
def s(tmp_path):
    return Stack(tmp_path / "audit.jsonl")


def _pay(s, mandate, amount=4500, n=[0], **over):
    n[0] += 1
    return s.execute(mandate, **{**dict(idempotency_key=f"op-{n[0]}", transaction_id=f"tx-{n[0]}",
                                        context={**CONTEXT, "amount": amount}), **over})


def _blocked(s, out, reason):
    assert out.status == "BLOCKED" and reason in out.reason, out
    assert s.calls == []


# ---- resource scope ----

def test_an_empty_scope_grants_no_resource(s):
    _blocked(s, s.execute(s.mandate(resource_scope=[])), "RESOURCE_SCOPE_EMPTY")


def test_every_resource_has_to_be_granted_in_writing(s):
    assert s.execute(s.mandate(resource_scope=["*"])).status == "EXECUTED"


def test_an_operation_without_a_resource_needs_no_scope(s):
    assert s.execute(s.mandate(resource_scope=[]), resource=None).status == "EXECUTED"


# ---- policy version ----

def test_a_mandate_without_a_policy_version_is_refused(s):
    _blocked(s, s.execute(s.mandate(policy_hash=None)), "POLICY_BINDING_MISSING")


def test_a_mandate_does_not_survive_a_policy_change(s):
    mandate = s.mandate()
    s.service.policy_hash = "sha256:" + "f" * 64
    _blocked(s, s.execute(mandate), "POLICY_BINDING_MISMATCH")


def test_a_verifier_that_knows_no_policy_does_not_invent_one(s):
    verifier = MandateVerifier(trusted_keys={s.issuer.kid: s.issuer.public_key()})
    result = asyncio.run(verifier.verify(
        s.mandate(policy_hash=None), subject="agent/payments-bot", action="send_payment",
        resource="vendor-1"))
    assert result.ok


# ---- total spend ----

def test_splitting_does_not_exceed_the_bound(s):
    m = s.mandate(constraints=BOUND)
    results = [_pay(s, m) for _ in range(4)]
    assert [r.status for r in results] == ["EXECUTED", "BLOCKED", "BLOCKED", "BLOCKED"]
    assert "MANDATE_BUDGET_EXCEEDED" in results[1].reason
    assert _pay(s, m, 500).status == "EXECUTED"                 # exactly what is left
    assert _pay(s, m, 1).status == "BLOCKED"
    assert sum(p["amount"] for p in s.calls) == 5000


@pytest.mark.parametrize("change", [
    dict(currency="usd"), dict(beneficiary_id="vendor-2"), dict(source="acct-2")],
    ids=lambda c: next(iter(c)))
def test_the_total_cannot_be_avoided_by_varying_the_payment(s, change):
    m = s.mandate(constraints=BOUND, resource_scope=["*"])
    assert _pay(s, m).status == "EXECUTED"
    out = _pay(s, m, context={**CONTEXT, "amount": 4500, **change}, resource="vendor-2")
    assert "MANDATE_BUDGET_EXCEEDED" in out.reason and len(s.calls) == 1


def test_mandates_have_separate_totals(s):
    assert _pay(s, s.mandate(constraints=BOUND)).status == "EXECUTED"
    assert _pay(s, s.mandate(constraints=BOUND)).status == "EXECUTED"


def test_concurrent_payments_cannot_exceed_the_bound(s):
    from tests._agent_credentials import agent
    m = s.mandate(constraints=BOUND)

    async def go():
        return await asyncio.gather(*(s.service.execute_with_mandate(
            mandate=m, actor="agent/payments-bot", action="send_payment", resource="vendor-1",
            context={**CONTEXT, "amount": 1000}, transaction_id=f"t{i}", idempotency_key=f"i{i}",
            tenant_id="tenant-1", agent=agent("tenant-1", "agent/payments-bot"))
            for i in range(20)))

    assert sum(r.status == "EXECUTED" for r in asyncio.run(go())) == 5


def test_a_blocked_payment_gives_its_share_back(s):
    m = s.mandate(constraints=BOUND)
    assert _pay(s, m, 100, transaction_id="same").status == "EXECUTED"
    for _ in range(5):
        assert "TRANSACTION_ALREADY_USED" in _pay(s, m, 4000, transaction_id="same").reason
    assert _pay(s, m, 4900).status == "EXECUTED"


def test_an_unknown_outcome_keeps_its_share(s):
    m, real = s.mandate(constraints=BOUND), s.service.upstream

    async def crash(_action, _payload):
        raise RuntimeError("connection lost")
    s.service.upstream = crash
    assert _pay(s, m).status == "EXECUTION_FAILED"
    s.service.upstream = real
    assert "MANDATE_BUDGET_EXCEEDED" in _pay(s, m).reason


def test_a_server_limit_replaces_the_default(s):
    s.service.coordinator.velocity_limits_for = lambda _a: [
        VelocityLimit(name="daily", window_seconds=60, max_amount=10000)]
    m = s.mandate(constraints=BOUND)
    assert [_pay(s, m).status for _ in range(3)] == ["EXECUTED", "EXECUTED", "BLOCKED"]


def test_a_mandate_without_an_amount_bound_is_unchanged(s):
    m = s.mandate()
    assert {_pay(s, m).status for _ in range(4)} == {"EXECUTED"}


# ---- payment fields ----

@pytest.mark.parametrize("field,value", [
    ("currency", None), ("currency", ""), ("currency", "  "), ("currency", 5),
    ("currency", ["EUR"]), ("beneficiary_id", None), ("beneficiary_id", " "), ("source", None)])
def test_a_payment_needs_real_fields(s, field, value):
    _blocked(s, s.execute(context={**CONTEXT, field: value}), "PROFILE_ERROR")


def test_the_corrected_requests_execute(s):
    assert s.execute().status == "EXECUTED" and s.calls[0]["currency"] == "EUR"
    assert s.mandate()["policy_hash"] == POLICY_HASH
