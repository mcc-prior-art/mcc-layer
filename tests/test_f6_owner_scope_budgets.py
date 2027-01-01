"""F6: owner-scope aggregate budgets and recipient binding for delegations,
through the real ``GovernanceService.execute_with_delegation`` with a real
coordinator, gate and counted upstream.

Before F6 (reproduced by the non-vacuity tests here):
  * every delegation had its own ``max_amount`` counter, so one owner issuing
    several delegations -- or several recipients, each holding one, acting
    together -- could move N x max_amount in one scope;
  * ``actor`` was taken from the caller: whoever held a copy of another
    agent's delegation could name that agent as actor.
"""

import asyncio
import json
import time

import pytest

from gateway.governance_service import GovernanceService
from mcc_core import InMemoryVelocityRegistry, RedisVelocityRegistry
from mcc_core.delegation import (
    DelegationOwnerBudgets,
    OwnerBudgetConfigError,
    owner_budgets_from_env,
)
from mcc_core.deployment_mode import EnforcementConfigError
from tests._agent_credentials import agent as trusted_agent
from tests.test_delegation_governance_service import (
    ACTION,
    PURPOSE,
    TENANT,
    _context,
    _delegation,
    _delegation_verifier,
    _Harness,
    _owner_key,
)

run = asyncio.run
BOT_A, BOT_B = "agent/payments-bot", "agent/payments-bot-2"


def _budgets(max_amount=500.0, owner_id="*", window=86400, **extra):
    return DelegationOwnerBudgets.from_config({"owner_budgets": [dict(
        tenant_id=TENANT, owner_id=owner_id, purpose=PURPOSE, currency="EUR",
        max_amount=max_amount, window_seconds=window, **extra)]})


def _stack(budgets, velocity=None):
    key = _owner_key()
    h = _Harness(delegation_verifier=_delegation_verifier(key), velocity=velocity)
    h.service.delegation_owner_budgets = budgets
    return key, h


def _pay(h, deleg, key, *, actor, amount, agent_actor=None):
    return run(h.execute(deleg, idempotency_key=key, actor=actor, context=_context(amount=amount),
                         agent=trusted_agent(TENANT, agent_actor or actor)))


# ---- owner-scope budget --------------------------------------------------

def test_baseline_without_owner_budget_two_delegations_double_the_limit():
    """Non-vacuity: what F6 closes. Two delegations of one owner, 500 each:
    1000 leaves."""
    key, h = _stack(None)
    now = int(time.time())
    d1 = _delegation(key, now=now, subject=BOT_A)
    d2 = _delegation(key, now=now, subject=BOT_A)
    assert _pay(h, d1, "b1", actor=BOT_A, amount=500).status == "EXECUTED"
    assert _pay(h, d2, "b2", actor=BOT_A, amount=500).status == "EXECUTED"
    assert sum(p["amount"] for _, p in h.seen) == 1000


def test_second_delegation_of_same_owner_shares_the_budget():
    key, h = _stack(_budgets(500))
    now = int(time.time())
    d1, d2 = _delegation(key, now=now, subject=BOT_A), _delegation(key, now=now, subject=BOT_A)
    assert _pay(h, d1, "s1", actor=BOT_A, amount=400).status == "EXECUTED"
    out = _pay(h, d2, "s2", actor=BOT_A, amount=400)
    assert out.status == "BLOCKED" and "OWNER_BUDGET_EXCEEDED" in out.reason
    assert _pay(h, d2, "s3", actor=BOT_A, amount=100).status == "EXECUTED"
    assert sum(p["amount"] for _, p in h.seen) == 500


def test_colluding_recipients_each_with_own_delegation_share_the_owner_budget():
    key, h = _stack(_budgets(500))
    now = int(time.time())
    da, db = _delegation(key, now=now, subject=BOT_A), _delegation(key, now=now, subject=BOT_B)
    assert _pay(h, da, "c1", actor=BOT_A, amount=300).status == "EXECUTED"
    assert _pay(h, db, "c2", actor=BOT_B, amount=300).status == "BLOCKED"
    assert len(h.seen) == 1


def test_owner_budget_refusal_releases_the_delegation_reservation():
    """A refusal by the owner budget must not consume the delegation's own
    counter: after the owner budget frees up... here: a smaller payment on
    the same delegation still fits its own max_amount."""
    key, h = _stack(_budgets(300))
    now = int(time.time())
    d = _delegation(key, now=now, subject=BOT_A, max_amount=500.0)
    assert _pay(h, d, "r1", actor=BOT_A, amount=400).status == "BLOCKED"  # owner 300
    assert _pay(h, d, "r2", actor=BOT_A, amount=300).status == "EXECUTED"
    assert h.seen and h.seen[0][1]["amount"] == 300


def test_blocked_after_reservation_releases_both_budgets():
    key, h = _stack(_budgets(500))
    now = int(time.time())
    d = _delegation(key, now=now, subject=BOT_A)
    h.service.integrity_monitor = None
    original = h.coordinator.enforce

    async def blocked_once(*a, **k):
        h.coordinator.enforce = original
        from mcc_core.coordinator import ActuationResult, ActuationStatus
        return ActuationResult(ActuationStatus.BLOCKED, "test: pre-dispatch refusal")
    h.coordinator.enforce = blocked_once
    assert _pay(h, d, "x1", actor=BOT_A, amount=500).status == "BLOCKED"
    assert _pay(h, d, "x2", actor=BOT_A, amount=500).status == "EXECUTED"


def test_each_owner_has_its_own_budget_under_wildcard_entry():
    key, h = _stack(_budgets(500))
    now = int(time.time())
    d1 = _delegation(key, now=now, subject=BOT_A, owner_id="owner/alex")
    d2 = _delegation(key, now=now, subject=BOT_A, owner_id="owner/maria")
    assert _pay(h, d1, "o1", actor=BOT_A, amount=500).status == "EXECUTED"
    assert _pay(h, d2, "o2", actor=BOT_A, amount=500).status == "EXECUTED"


def test_exact_owner_entry_takes_precedence_over_wildcard():
    budgets = DelegationOwnerBudgets.from_config({"owner_budgets": [
        dict(tenant_id=TENANT, owner_id="*", purpose=PURPOSE, currency="EUR",
             max_amount=500, window_seconds=86400),
        dict(tenant_id=TENANT, owner_id="owner/alex", purpose=PURPOSE, currency="EUR",
             max_amount=100, window_seconds=86400)]})
    key, h = _stack(budgets)
    d = _delegation(key, now=int(time.time()), subject=BOT_A)
    assert _pay(h, d, "p1", actor=BOT_A, amount=200).status == "BLOCKED"
    assert _pay(h, d, "p2", actor=BOT_A, amount=100).status == "EXECUTED"


def test_no_matching_owner_budget_is_refused_not_unlimited():
    key, h = _stack(_budgets(500))
    d = _delegation(key, now=int(time.time()), subject=BOT_A, purpose="payroll")
    out = run(h.execute(d, idempotency_key="u1", actor=BOT_A, purpose="payroll",
                        agent=trusted_agent(TENANT, BOT_A)))
    assert out.status == "BLOCKED" and "OWNER_BUDGET_UNDEFINED" in out.reason
    assert h.seen == []


def test_concurrent_spending_across_delegations_never_exceeds_owner_budget():
    key, h = _stack(_budgets(1000))
    now = int(time.time())
    delegs = [_delegation(key, now=now, subject=BOT_A) for _ in range(10)]

    async def go():
        return await asyncio.gather(*[
            h.execute(d, idempotency_key=f"cc{i}", actor=BOT_A, context=_context(amount=300),
                      agent=trusted_agent(TENANT, BOT_A))
            for i, d in enumerate(delegs)])
    outs = run(go())
    assert sum(o.status == "EXECUTED" for o in outs) == 3
    assert sum(p["amount"] for _, p in h.seen) == 900


from tests.test_delegation_governance_service import REDIS_URL, _redis_reachable  # noqa: E402


@pytest.mark.skipif(not run(_redis_reachable()), reason=f"NOT TESTED: no Redis reachable at {REDIS_URL}")
def test_two_gateway_instances_on_real_redis_share_the_owner_budget():
    import redis.asyncio as aioredis
    prefix = f"f6-{time.time_ns()}"

    async def go():
        clients = [aioredis.from_url(REDIS_URL, decode_responses=True) for _ in range(2)]
        try:
            key = _owner_key()
            hs = []
            for c in clients:
                h = _Harness(delegation_verifier=_delegation_verifier(key),
                             velocity=RedisVelocityRegistry(c, namespace=f"mcc:test:{prefix}:"))
                h.service.delegation_owner_budgets = _budgets(1000, owner_id=f"owner/{prefix}")
                hs.append(h)
            now = int(time.time())
            tasks = []
            for i in range(12):
                d = _delegation(key, now=now, subject=BOT_A, owner_id=f"owner/{prefix}")
                tasks.append(hs[i % 2].execute(d, idempotency_key=f"rr{i}", actor=BOT_A,
                                               context=_context(amount=300),
                                               agent=trusted_agent(TENANT, BOT_A)))
            outs = await asyncio.gather(*tasks)
            return outs, sum(len(h.seen) for h in hs)
        finally:
            for c in clients:
                await c.aclose()
    outs, sent = run(go())
    assert sum(o.status == "EXECUTED" for o in outs) == 3 == sent


# ---- recipient binding ---------------------------------------------------

def test_other_agent_with_copied_delegation_is_refused():
    key, h = _stack(_budgets(500))
    d = _delegation(key, now=int(time.time()), subject=BOT_A)
    # B authenticates as itself but names A as actor
    out = _pay(h, d, "i1", actor=BOT_A, amount=100, agent_actor=BOT_B)
    assert out.status == "BLOCKED" and "AGENT_PRINCIPAL_MISMATCH" in out.reason
    # B names itself: the delegation's subject is A
    out = _pay(h, d, "i2", actor=BOT_B, amount=100)
    assert out.status == "BLOCKED"
    # no agent at all
    out = run(h.execute(d, idempotency_key="i3", actor=BOT_A, agent=None))
    assert out.status == "BLOCKED" and "AGENT_IDENTITY_REQUIRED" in out.reason
    assert h.seen == []
    # A itself, same idempotency key as B's refused attempt
    assert _pay(h, d, "i1", actor=BOT_A, amount=100).status == "EXECUTED"


def test_agent_from_other_tenant_is_refused():
    key, h = _stack(_budgets(500))
    d = _delegation(key, now=int(time.time()), subject=BOT_A)
    out = run(h.execute(d, idempotency_key="t1", actor=BOT_A, agent=trusted_agent("tenant-2", BOT_A)))
    assert out.status == "BLOCKED" and h.seen == []


# ---- config ------------------------------------------------------------

@pytest.mark.parametrize("config", [
    None, [], {}, {"owner_budgets": []}, {"owner_budgets": {}}, {"owner_budgets": [], "x": 1},
    {"owner_budgets": [{"tenant_id": TENANT}]},
    {"owner_budgets": [dict(tenant_id=TENANT, owner_id="*", purpose=PURPOSE, currency="EUR",
                            max_amount=10, window_seconds=60, extra=1)]},
])
def test_malformed_config_is_refused(config):
    with pytest.raises(OwnerBudgetConfigError):
        DelegationOwnerBudgets.from_config(config)


@pytest.mark.parametrize("field,value", [
    ("tenant_id", ""), ("owner_id", " x"), ("purpose", 5), ("currency", "eur "),
    ("max_amount", 0), ("max_amount", -1), ("max_amount", float("nan")), ("max_amount", float("inf")),
    ("max_amount", True), ("max_amount", "10"), ("max_amount", 10**400),
    ("window_seconds", 0), ("window_seconds", 1.5), ("window_seconds", True),
])
def test_invalid_entry_values_are_refused(field, value):
    entry = dict(tenant_id=TENANT, owner_id="*", purpose=PURPOSE, currency="EUR",
                 max_amount=10, window_seconds=60)
    entry[field] = value
    with pytest.raises(OwnerBudgetConfigError):
        DelegationOwnerBudgets.from_config({"owner_budgets": [entry]})


def test_duplicate_entry_is_refused():
    e = dict(tenant_id=TENANT, owner_id="*", purpose=PURPOSE, currency="EUR",
             max_amount=10, window_seconds=60)
    with pytest.raises(OwnerBudgetConfigError):
        DelegationOwnerBudgets.from_config({"owner_budgets": [e, dict(e, currency="eur")]})


def test_env_loader(tmp_path):
    assert owner_budgets_from_env({}) is None
    with pytest.raises(OwnerBudgetConfigError):
        owner_budgets_from_env({"MCC_DELEGATION_OWNER_BUDGETS_CONFIG": str(tmp_path / "missing")})
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(OwnerBudgetConfigError):
        owner_budgets_from_env({"MCC_DELEGATION_OWNER_BUDGETS_CONFIG": str(bad)})
    good = tmp_path / "ok.json"
    good.write_text(json.dumps({"owner_budgets": [dict(
        tenant_id=TENANT, owner_id="*", purpose=PURPOSE, currency="EUR",
        max_amount=10, window_seconds=60)]}))
    assert owner_budgets_from_env({"MCC_DELEGATION_OWNER_BUDGETS_CONFIG": str(good)}) is not None


def test_enforcement_with_delegation_requires_owner_budgets():
    from gateway.governance_api import _delegation_owner_budgets
    with pytest.raises(EnforcementConfigError, match="MCC_DELEGATION_OWNER_BUDGETS_CONFIG"):
        _delegation_owner_budgets({"MCC_DEPLOYMENT_MODE": "enforcement"}, object())
    # delegation disabled, or reference mode: not required
    assert _delegation_owner_budgets({"MCC_DEPLOYMENT_MODE": "enforcement"}, None) is None
    assert _delegation_owner_budgets({}, object()) is None
