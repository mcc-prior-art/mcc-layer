"""Consensus evidence on the egress proxy and main.py is bound to the tenant.

The gateway's coordinator has been tenant-bound since F1; the coordinators
embedded in the egress proxy and main.py were not. Reproduced on ``main`` at
``4cd7bdb`` with two deployments for different tenants that share one Redis
and one evaluator pool, and a principal id present in both tenants:

* egress proxy: tenant B's proxy EXECUTED with the challenge and votes made for
  tenant A's operation (upstream +1), and A's challenge was spent;
* main.py: tenant B got a signed decision token from tenant A's challenge and
  votes.

Now challenges are issued to (tenant, principal), votes must carry the tenant
and the coordinator re-checks both against the token's signed tenant.
"""
from __future__ import annotations

import os
import tempfile
import uuid

import pytest
from fastapi.testclient import TestClient

import main
from mcc_core import issue_vote
from tests._fakeredis import FakeRedis
from tests.test_runtime_redis import FUTURE, _two_instances, run

# ======================================================================
# egress proxy: two proxies, one Redis, one evaluator pool
# ======================================================================

KEY_B = "tenant-b-agent-egress-key-0123456789"


@pytest.fixture()
def proxies():
    from egress_proxy.app import build_app
    from tests._agent_credentials import write_registry_file
    from tests._egress_harness import EgressHarness
    from tests.ha._redis_lab import REDIS_AVAILABLE, RealRedisServer
    if not REDIS_AVAILABLE:
        pytest.skip("redis-server binary not available")
    server = RealRedisServer().start()
    env = {f"MCC_{b}_BACKEND": "redis" for b in ("NONCE", "CHALLENGE", "IDEMPOTENCY")}
    env["MCC_REDIS_URL"] = server.url
    try:
        a = EgressHarness(env=dict(env))                 # tenant "governed-agent-demo"
        s_b = a.settings.model_copy(update={
            "tenant_id": "tenant-b",
            "audit_log_path": os.path.join(tempfile.mkdtemp(prefix="egress-b-"), "audit.jsonl")})
        reg = os.path.join(tempfile.mkdtemp(prefix="egress-b-agents-"), "agents.json")
        write_registry_file(reg, "tenant-b", {"agent/egress": KEY_B})
        app_b = build_app(s_b, env={**env, "MCC_AGENT_CREDENTIALS_CONFIG": reg})
        # One event loop per client for the whole test: Redis connections are
        # bound to the loop that opened them.
        with a.client, TestClient(app_b) as client_b:
            yield a, app_b, client_b
    finally:
        server.stop()


def _op(a, t):
    return dict(method="POST", url=a.url("/charge"), body={"amount": 1000}, actor="agent/egress",
                resource="acct-1", transaction_id=t, idempotency_key=t)


def _round1(a):
    t = "a-" + uuid.uuid4().hex[:8]
    r1 = a.post(**_op(a, t)).json()
    assert r1["outcome"] == "CONSENSUS_REQUIRED"
    return t, r1


def _action(a):
    return a.canonical(method="POST", url=a.url("/charge"), body={"amount": 1000})


def _at_b(client_b, a, challenge_id, votes):
    t = "b-" + uuid.uuid4().hex[:8]
    return client_b.post("/v1/http/execute", headers={"x-api-key": KEY_B},
                         json={**_op(a, t), "challenge_id": challenge_id, "votes": votes}).json()


def test_egress_challenge_names_its_tenant_and_the_owner_executes(proxies):
    a, _, _ = proxies
    t, r1 = _round1(a)
    assert r1["tenant_id"] == a.settings.tenant_id
    before = len(a.seen)
    r = a.post(**_op(a, t), challenge_id=r1["challenge_id"],
               votes=a.votes(_action(a), actor="agent/egress", nonce=r1["nonce"])).json()
    assert r["executed"] is True and len(a.seen) == before + 1


def test_egress_other_tenant_cannot_use_the_evidence_and_does_not_spend_it(proxies):
    a, _, client_b = proxies
    t, r1 = _round1(a)
    votes = a.votes(_action(a), actor="agent/egress", nonce=r1["nonce"])
    before = len(a.seen)
    r = _at_b(client_b, a, r1["challenge_id"], votes)
    assert r["executed"] is False and r["outcome"] == "DENY"
    assert len(a.seen) == before
    # Tenant A's challenge is still unspent: A executes with it.
    r = a.post(**_op(a, t), challenge_id=r1["challenge_id"], votes=votes).json()
    assert r["executed"] is True and len(a.seen) == before + 1


def test_egress_votes_relabelled_for_the_other_tenant_do_not_help(proxies):
    """Votes signed for tenant B over A's challenge: B's coordinator refuses
    the challenge (issued to A); nothing is sent."""
    a, _, client_b = proxies
    _, r1 = _round1(a)
    votes = a.votes(_action(a), actor="agent/egress", nonce=r1["nonce"], tenant_id="tenant-b")
    before = len(a.seen)
    r = _at_b(client_b, a, r1["challenge_id"], votes)
    assert r["executed"] is False and len(a.seen) == before


def test_egress_dispatch_boundary_alone_refuses_the_other_tenants_evidence(proxies):
    """B's issuance check removed: B's coordinator still refuses. (Its gate
    runs first and claims the nonce, which is why the issuance check exists.)"""
    a, app_b, client_b = proxies
    app_b.state.egress_service.rt.client.bind_tenant = False
    _, r1 = _round1(a)
    before = len(a.seen)
    r = _at_b(client_b, a, r1["challenge_id"],
              a.votes(_action(a), actor="agent/egress", nonce=r1["nonce"]))
    assert r["executed"] is False and len(a.seen) == before


@pytest.mark.parametrize("tenant", [None, "tenant-b", ""])
def test_egress_votes_without_the_proxy_tenant_are_refused(proxies, tenant):
    a, _, _ = proxies
    t, r1 = _round1(a)
    before = len(a.seen)
    r = a.post(**_op(a, t), challenge_id=r1["challenge_id"],
               votes=a.votes(_action(a), actor="agent/egress", nonce=r1["nonce"],
                             tenant_id=tenant)).json()
    assert r["executed"] is False and len(a.seen) == before


def test_egress_non_vacuity_unbound_proxy_accepts_the_other_tenants_evidence(proxies):
    """Both proxies unbound (the state before this change: unscoped challenges,
    untenanted votes): the same request executes. The refusals above are the
    binding."""
    a, app_b, client_b = proxies
    for app in (a.app, app_b):
        client = app.state.egress_service.rt.client
        client.bind_tenant = False
        client.coordinator.bind_consensus_tenant = False
    _, r1 = _round1(a)
    before = len(a.seen)
    r = _at_b(client_b, a, r1["challenge_id"],
              a.votes(_action(a), actor="agent/egress", nonce=r1["nonce"], tenant_id=None))
    assert r["executed"] is True and len(a.seen) == before + 1


# ======================================================================
# main.py: two processes for different tenants, one Redis, one pool
# ======================================================================

def _challenge(mcc, tenant, *, sid="bob"):
    return run(mcc.issue_challenge(tenant, main.ChallengeRequest(
        session_id=sid, intent="send_payment", args={"amount": 100}, resource="r1")))


def _votes(evals, ch, *, tenant_id):
    return [issue_vote(e, evaluator_id=f"eval-{i}", verdict="ALLOW", action=ch.action,
                       payload={"amount": 100}, actor=ch.actor, not_before=0, not_after=FUTURE,
                       resource=ch.resource, policy_hash=ch.policy_hash, nonce=ch.nonce,
                       tenant_id=tenant_id)
            for i, e in enumerate(evals)]


def _evaluate(mcc, tenant, ch, votes, *, sid="bob"):
    return run(mcc.evaluate(tenant, main.EvaluateRequest(
        session_id=sid, intent="send_payment", args={"amount": 100}, resource="r1",
        challenge_id=ch.challenge_id, votes=votes,
        idempotency_key="k-" + uuid.uuid4().hex[:8])))


@pytest.fixture()
def mains(tmp_path, monkeypatch):
    return _two_instances(tmp_path, monkeypatch, redis_client=FakeRedis())


def test_main_challenge_names_tenant_and_principal(mains):
    a, _, evals = mains
    ch = _challenge(a, "tenant-a")
    assert ch.tenant_id == "tenant-a" and ch.principal_id == "agent/bob"
    res = _evaluate(a, "tenant-a", ch, _votes(evals, ch, tenant_id="tenant-a"))
    assert res.decision.value == "ALLOW" and res.decision_token["tenant_id"] == "tenant-a"


def test_main_other_tenant_gets_no_token_and_does_not_spend_the_challenge(mains):
    a, b, evals = mains
    ch = _challenge(a, "tenant-a")
    votes = _votes(evals, ch, tenant_id="tenant-a")
    res = _evaluate(b, "tenant-b", ch, votes)
    assert res.decision.value == "DENY" and res.decision_token is None
    ok = _evaluate(a, "tenant-a", ch, votes)
    assert ok.decision.value == "ALLOW" and ok.decision_token


@pytest.mark.parametrize("tenant", [None, "tenant-b"])
def test_main_votes_for_no_or_another_tenant_are_refused_by_the_coordinator(mains, tenant):
    """The challenge matches; only the votes are wrong. decide() does not look
    at votes, so this refusal is the coordinator's own tenant check."""
    a, _, evals = mains
    ch = _challenge(a, "tenant-a")
    res = _evaluate(a, "tenant-a", ch, _votes(evals, ch, tenant_id=tenant))
    assert res.decision.value == "DENY" and res.decision_token is None
    assert "consensus" in res.reason.lower()


def test_main_coordinator_is_tenant_bound(mains):
    a, _, _ = mains
    assert a.governance.coordinator.bind_consensus_tenant is True
