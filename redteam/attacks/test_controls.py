"""Honest calls through the same stack execute. Without these the corpus would
also pass against a system that refuses everything. Not counted as attacks."""
import pytest
from _harness import *


def _approval(s):
    req = run(s.service.create_approval(
        agent=caller(), actor=ACTOR, action=ACTION, resource=RESOURCE, tenant_id=TENANT,
        payload=payment(), transaction_id="tx-1", policy_hash=POLICY_HASH))
    return run(s.service.approve(req["request_id"]))


def test_a_payment_under_a_mandate_executes():
    s = Stack()
    out = run(s.execute(s.mandate(), idempotency_key="k"))
    assert out.status == "EXECUTED" and s.executed == [(ACTION, payment())]


def test_a_payment_with_pilot_limits_executes():
    s = Stack(velocity_limits_for=pilot_limits_for())
    m = s.mandate(resource_scope=["*"])
    for i in range(2):
        assert run(s.execute(m, idempotency_key=f"k{i}", context=payment(amount=4500))).status == "EXECUTED"


def test_a_revocable_mandate_that_is_not_revoked_executes():
    s = Stack()
    assert run(s.execute(s.mandate(revocation_required=True), idempotency_key="k")).status == "EXECUTED"


@pytest.mark.parametrize("route", ["execute_with_approval", "execute_with_mandate"])
def test_an_approved_payment_executes_on_both_routes(route):
    s = Stack()
    out = run(getattr(s.service, route)(
        agent=caller(), mandate=_approval(s), actor=ACTOR, action=ACTION, resource=RESOURCE,
        context=payment(), transaction_id="tx-1", idempotency_key="k", tenant_id=TENANT))
    assert out.status == "EXECUTED" and len(s.executed) == 1


@pytest.mark.parametrize("action,resource,constraints,context", [
    ("discount_offer", None, {"max_requested_discount_percent": 20}, {"requested_discount_percent": 10}),
    ("wire_out", RESOURCE, {"max_amount": 5000}, {"amount": 100}),
    ("pay_x", RESOURCE, {}, payment()),
])
def test_the_other_actions_the_attacks_use_execute(action, resource, constraints, context):
    s = Stack()
    m = s.mandate(action_scope=[action], resource_scope=[] if resource is None else [resource],
                  constraints=constraints)
    out = run(s.execute(m, idempotency_key="k", action=action, resource=resource, context=context))
    assert out.status == "EXECUTED", out.reason


def test_a_genuine_token_passes_the_coordinator_once():
    s = Stack()
    tok = s.engine.issue_token(verdict="ALLOW", subject=ACTOR, action=ACTION, payload=payment(),
                               idempotency_key="k", tenant_id=TENANT, actor_id=ACTOR,
                               resource_id=RESOURCE)

    async def ex():
        s.executed.append(("X", {}))
    assert run(s.coordinator.enforce(token=tok, action=ACTION, payload=payment(), executor=ex)).status.value == "EXECUTED"
    assert len(s.executed) == 1
