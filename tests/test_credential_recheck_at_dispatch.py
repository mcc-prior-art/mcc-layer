"""A credential revoked after the decision is refused at dispatch.

Online revocation (F2, #179) is asked once per request, by the auth
middleware, before the route runs. Reproduced on ``main`` at ``4cd7bdb``: a
credential revoked while its request was already past that check -- here
during the idempotency reservation, i.e. after the decision token was signed
and before dispatch ownership -- still dispatched (gateway: EXECUTED, one
actuator call; egress proxy: executed, one upstream request).

Now the token names the agent's ``credential_id`` (signed claim) and the
coordinator asks the same revocation list immediately before it commits
dispatch ownership: REVOKED or an unreadable list -> BLOCKED, reservations
released, nothing sent.
"""
from __future__ import annotations

import asyncio
import json
import uuid

import httpx

import pytest

from mcc_core import InMemoryRevocationRegistry
from mcc_core.mandate import RevocationStatus
from tests.test_agent_revocation import _gateway
from tests.test_v05_agent_identity_http import KEY_A, KEY_A2

run = asyncio.run


def _revoke_during_reservation(coordinator, revocations, credential_id):
    """Revoke ``credential_id`` inside the coordinator, after the decision token
    was signed and before dispatch ownership is committed."""
    real = coordinator.idempotency.reserve

    async def reserve(*a, **kw):
        await revocations.revoke(credential_id)
        return await real(*a, **kw)
    coordinator.idempotency.reserve = reserve
    return real


# ======================================================================
# gateway (mandate route, real FastAPI routes + auth middleware)
# ======================================================================

def _gw():
    dep, g = _gateway()
    return dep, g, g.client.app.state.mcc_agent_revocations


def test_gateway_token_names_the_credential():
    dep, g, _ = _gw()
    r = g.execute(dep.mandate(), key=KEY_A, idem="k-" + uuid.uuid4().hex[:6])
    assert r.json()["status"] == "EXECUTED"
    assert g.tokens[-1]["auth_claims"]["credential_id"] == "cred-a-1"


def test_gateway_credential_revoked_before_dispatch_executes_nothing():
    dep, g, revocations = _gw()
    real = _revoke_during_reservation(g.service.coordinator, revocations, "cred-a-1")
    r = g.execute(dep.mandate(), key=KEY_A, idem="k-1")
    out = r.json()
    assert out["status"] == "BLOCKED" and "AGENT_CREDENTIAL_REVOKED" in out["reason"], out
    assert g.calls == []
    kinds = [json.loads(x)["kind"] for x in open(g.audit_path).read().splitlines()]
    assert "actuation_result" not in kinds
    # Released, not spent: the agent's rotated credential executes the same
    # operation (same idempotency key) once.
    g.service.coordinator.idempotency.reserve = real
    r = g.execute(dep.mandate(), key=KEY_A2, idem="k-1")
    assert r.json()["status"] == "EXECUTED" and len(g.calls) == 1


@pytest.mark.parametrize("answer", [RevocationStatus.UNAVAILABLE, None, "ACTIVE?"], ids=str)
def test_gateway_unreadable_list_at_dispatch_executes_nothing(answer):
    dep, g, _ = _gw()

    class Flaky(InMemoryRevocationRegistry):
        """ACTIVE for the middleware's check, unreadable at dispatch."""
        def __init__(self):
            super().__init__()
            self.n = 0

        async def check(self, _id):
            self.n += 1
            return RevocationStatus.ACTIVE if self.n == 1 else answer
    g.service.coordinator.credential_revocations = flaky = Flaky()
    g.client.app.state.mcc_agent_revocations = flaky
    # The middleware holds its own reference; give it the same object.
    for m in g.client.app.user_middleware:
        if "revocations" in m.kwargs:
            m.kwargs["revocations"] = flaky
    g.client.app.middleware_stack = g.client.app.build_middleware_stack()
    r = g.execute(dep.mandate(), key=KEY_A, idem="k-u")
    out = r.json()
    assert out["status"] == "BLOCKED" and "AGENT_REVOCATION_UNAVAILABLE" in out["reason"], out
    assert g.calls == []


def test_gateway_non_vacuity_without_the_dispatch_check_the_revoked_credential_executes():
    dep, g, revocations = _gw()
    g.service.coordinator.credential_revocations = None
    _revoke_during_reservation(g.service.coordinator, revocations, "cred-a-1")
    r = g.execute(dep.mandate(), key=KEY_A, idem="k-nv")
    assert r.json()["status"] == "EXECUTED" and len(g.calls) == 1


# ======================================================================
# egress proxy
# ======================================================================

@pytest.fixture()
def ehz():
    from tests._egress_harness import EgressHarness
    return EgressHarness(require_consensus=False)


def _charge(ehz, t):
    return ehz.post(method="POST", url=ehz.url("/charge"), body={"amount": 10}, actor="agent/egress",
                   transaction_id=t, idempotency_key=t).json()


def _egress_credential(ehz):
    rt = ehz.app.state.egress_service.rt
    reg = ehz.app.state.mcc_agent_registries[-1]
    return rt, reg.authenticate(ehz.key_for("agent/egress")).agent.credential_id


def test_egress_credential_revoked_before_dispatch_sends_nothing(ehz):
    rt, cred = _egress_credential(ehz)
    _revoke_during_reservation(rt.client.coordinator, ehz.app.state.mcc_agent_revocations, cred)
    before = len(ehz.seen)
    r = _charge(ehz, "t-" + uuid.uuid4().hex[:6])
    assert r["executed"] is False and len(ehz.seen) == before


def test_egress_token_names_the_credential(ehz):
    rt, cred = _egress_credential(ehz)
    seen = []
    real = rt.client.engine.issue_token

    def spy(**kw):
        tok = real(**kw)
        seen.append(tok)
        return tok
    rt.client.engine.issue_token = spy
    assert _charge(ehz, "t-" + uuid.uuid4().hex[:6])["executed"] is True
    assert seen[-1]["auth_claims"]["credential_id"] == cred


def test_egress_non_vacuity_without_the_dispatch_check_the_revoked_credential_sends(ehz):
    rt, cred = _egress_credential(ehz)
    rt.client.coordinator.credential_revocations = None
    _revoke_during_reservation(rt.client.coordinator, ehz.app.state.mcc_agent_revocations, cred)
    before = len(ehz.seen)
    assert _charge(ehz, "t-" + uuid.uuid4().hex[:6])["executed"] is True
    assert len(ehz.seen) == before + 1


# ======================================================================
# gateway consensus route (real HTTP server, real evaluator votes)
# ======================================================================

@pytest.fixture(scope="module")
def nhz():
    from tests._notify_harness import NotifyPilotHarness
    h = NotifyPilotHarness(env={"MCC_REQUIRE_CONSENSUS": "1", "MCC_REQUIRE_CHALLENGE": "1"})
    yield h
    h.close()


def test_gateway_consensus_route_credential_revoked_before_dispatch_executes_nothing(nhz):
    from pilot_notify import recorded_receipts, reset_receipts
    from tests._notify_harness import agent_key
    from tests.test_f1_consensus_identity_http import A, _corr, _execute, _own_material
    reset_receipts()
    coordinator = nhz.service.coordinator
    assert coordinator.credential_revocations is not None
    cred = f"cred-{A}"                      # tests/_notify_harness.py naming
    corr = _corr()
    fc, ch, votes = _own_material(nhz, A, corr)
    real = _revoke_during_reservation(coordinator, coordinator.credential_revocations, cred)
    try:
        r = _execute(nhz, agent_key(A), actor=A, fc=fc, ch=ch, votes=votes, idem=corr)
    finally:
        coordinator.idempotency.reserve = real
    out = r.json()
    assert out["status"] == "BLOCKED" and "AGENT_CREDENTIAL_REVOKED" in out["reason"], out
    assert len(recorded_receipts()) == 0


# ======================================================================
# Pilot Execution API (real HTTP server, real auth middleware)
# ======================================================================

@pytest.fixture()
def pea():
    import tempfile
    from pathlib import Path

    from fastapi import FastAPI

    from examples._demo_server import DemoServer, free_port
    from examples.external_pilot.actuator.demo_actuator import build_demo_actuator
    from examples.external_pilot.scenarios import ACTION, TENANTS_AUTHORITY
    from gateway.proposal_api import mount_proposal_routes
    from gateway.proposal_execution_api import mount_proposal_execution_routes
    from gateway.proposal_execution_stack import build_proposal_execution_stack
    from mcc_core import InMemoryIdempotencyRegistry, InMemoryNonceRegistry
    from mcc_core.agent_identity import AGENT_IDENTITY_STRICT, AgentCredentialRegistry
    from mcc_proposal import InMemoryProposalRegistry, MCCProposalService
    upstream, ledger = build_demo_actuator()
    proposals, idem = InMemoryProposalRegistry(), InMemoryIdempotencyRegistry()
    stack = build_proposal_execution_stack(
        proposals=proposals, idempotency=idem, nonces=InMemoryNonceRegistry(),
        tenants=TENANTS_AUTHORITY, action=ACTION, upstream=upstream,
        audit_log_path=str(Path(tempfile.mkdtemp()) / "audit.jsonl"))
    tenant = next(iter(TENANTS_AUTHORITY))
    reg = AgentCredentialRegistry.from_key_map({"pea-key-a": (tenant, "agent/a")})
    app = FastAPI()
    mount_proposal_routes(app, MCCProposalService(proposals=proposals, durable_execution_state=idem),
                          agent_credentials=reg, identity_mode=AGENT_IDENTITY_STRICT)
    mount_proposal_execution_routes(app, stack.service, agent_credentials=reg,
                                    identity_mode=AGENT_IDENTITY_STRICT)
    port = free_port()
    srv = DemoServer(app, port)
    srv.start()
    cred = reg.authenticate("pea-key-a").agent.credential_id
    yield (f"http://127.0.0.1:{port}", ledger, ACTION, upstream.resource, stack, app, cred)
    srv.stop()


def _pea_propose(base, op, action, resource):
    r = httpx.post(f"{base}/v1/proposals", headers={"x-api-key": "pea-key-a"}, timeout=15, json={
        "logical_operation_id": op, "actor": "agent/a", "action": action, "resource": resource,
        "payload": {"title": "f2", "amount": 1}})
    assert r.json()["status"] == "PROPOSED", r.text


def test_pilot_execution_api_credential_revoked_before_dispatch_executes_nothing(pea):
    base, ledger, action, resource, stack, app, cred = pea
    _pea_propose(base, "op-f2", action, resource)
    revs = app.state.mcc_agent_revocations
    assert stack.coordinator.credential_revocations is revs
    real = _revoke_during_reservation(stack.coordinator, revs, cred)
    try:
        r = httpx.post(f"{base}/v1/operations/op-f2/execute", headers={"x-api-key": "pea-key-a"},
                       timeout=15)
    finally:
        stack.coordinator.idempotency.reserve = real
    assert "AGENT_CREDENTIAL_REVOKED" in r.text, r.text
    assert ledger.entries == []


def test_pilot_execution_api_token_names_the_credential(pea):
    base, ledger, action, resource, stack, app, cred = pea
    _pea_propose(base, "op-f2b", action, resource)
    seen = []
    real = stack.coordinator.enforce

    async def enforce(**kw):
        seen.append(kw["token"])
        return await real(**kw)
    stack.coordinator.enforce = enforce
    r = httpx.post(f"{base}/v1/operations/op-f2b/execute", headers={"x-api-key": "pea-key-a"},
                   timeout=15)
    assert r.json()["status"] == "EXECUTED" and len(ledger.entries) == 1
    assert seen[0]["auth_claims"]["credential_id"] == cred
