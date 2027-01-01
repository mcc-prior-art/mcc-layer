"""Revoking an agent credential takes effect on running services.

Before, a service read the registry file once at startup, so a stolen key kept
working until every service was restarted.
"""
from __future__ import annotations

import asyncio
import json
import runpy
import sys
import threading
import time

import httpx
import pytest

from mcc_core import InMemoryNonceRegistry, InMemoryRevocationRegistry
from mcc_core.agent_identity import AgentCredentialRegistry, hash_agent_key
from mcc_core.agent_signature import install_agent_auth
from mcc_core.mandate import RevocationConfigError, RevocationStatus
from tests.ha._redis_lab import REDIS_SERVER_BIN, RealRedisServer
from tests.test_agent_signature import KEYS, App, FakeApp, make_registry, signature
from tests.test_v05_agent_identity_http import KEY_A, KEY_A2, KEY_B, SHARED, Deployment

run = asyncio.run
BEARER = [(b"x-api-key", b"bearer-key")]


# ---- every request asks the list ----

def test_a_signing_agent_is_refused_from_the_next_request_on():
    app = App()
    assert app.send(signature(jti="1" * 24)) == (200, None)
    run(app.revocations.revoke("cred-a"))
    assert app.send(signature(jti="2" * 24)) == (403, "AGENT_CREDENTIAL_REVOKED")
    assert app.send(signature("cred-b")) == (200, None)
    assert len(app.calls) == 2


def test_a_bearer_agent_is_refused_from_the_next_request_on():
    app = App()
    assert app.send(headers=BEARER) == (200, None)
    run(app.revocations.revoke("cred-bearer"))
    assert app.send(headers=BEARER) == (403, "AGENT_CREDENTIAL_REVOKED")
    # Neither a second header nor the unverified signature header hides it.
    assert app.send(headers=[(b"x-api-key", b"other"), *BEARER])[0] == 403
    assert app.send("garbage", headers=BEARER)[0] == 401
    assert len(app.calls) == 1


@pytest.mark.parametrize("answer", [RevocationStatus.UNAVAILABLE, None, "ACTIVE?"], ids=str)
def test_an_unreadable_list_refuses_agents_and_nobody_else(answer):
    class Down(InMemoryRevocationRegistry):
        async def check(self, _id):
            return answer
    app = App(InMemoryNonceRegistry(), Down())
    assert app.send(signature()) == (503, "AGENT_REVOCATION_UNAVAILABLE")
    assert app.send(headers=BEARER) == (503, "AGENT_REVOCATION_UNAVAILABLE")
    assert app.calls == []
    assert app.send(headers=[(b"x-api-key", b"not an agent")])[0] == 200   # the app decides


def test_enforcement_needs_a_shared_list():
    bearer_only = AgentCredentialRegistry.from_key_map({"k": ("t", "agent/x")})
    with pytest.raises(RevocationConfigError):
        install_agent_auth(FakeApp(), bearer_only, env={"MCC_DEPLOYMENT_MODE": "enforcement"})


def test_route_groups_with_their_own_registry_objects_share_one_list():
    app = FakeApp()
    for _ in range(2):
        install_agent_auth(app, AgentCredentialRegistry.from_key_map({"k": ("t", "agent/x")}), env={})
    assert len(app.added) == 2 and app.added[0]["revocations"] is app.added[1]["revocations"]


# ---- the operator route ----

def _gateway():
    dep = Deployment()
    return dep, dep.gateway()


def _revoke(g, credential, headers=None):
    return g.client.post(f"/agents/credentials/{credential}/revoke", headers=g.op if headers is None else headers)


def test_the_operator_route(monkeypatch):
    dep, g = _gateway()
    for headers in ({}, {"x-operator-key": "wrong"}, {"x-api-key": KEY_A}, {"x-api-key": SHARED["tenant-A"]}):
        assert _revoke(g, "cred-a-1", headers).status_code == 403
    assert _revoke(g, "cred-typo").status_code == 404         # a typo is not reported as done
    r = _revoke(g, "cred-a-1")
    assert r.status_code == 200 and r.json() == {"ok": True, "shared": False, "audited": True}
    assert _revoke(g, "cred-a-1").status_code == 200
    record = json.loads(open(g.audit_path).read().splitlines()[-1])
    assert record["kind"] == "agent_credential_revoked" and record["credential_id"] == "cred-a-1"

    def broken(_entry):
        raise OSError("disk full")
    monkeypatch.setattr(g.service.coordinator.audit, "append", broken)
    assert _revoke(g, "cred-b-1").json() == {"ok": True, "shared": False, "audited": False}


def test_a_revocation_that_did_not_happen_is_an_error(monkeypatch):
    _dep, g = _gateway()

    async def fails(self, _id):
        return False
    monkeypatch.setattr(InMemoryRevocationRegistry, "revoke", fails)
    r = _revoke(g, "cred-a-1")
    assert r.status_code == 503 and "NOT_REVOKED" in r.json()["detail"]


def test_a_revoked_agent_executes_nothing_and_its_other_credential_works():
    dep, g = _gateway()
    m = dep.mandate()
    assert _revoke(g, "cred-a-1").status_code == 200
    r = g.execute(m, key=KEY_A, idem="k")
    assert r.status_code == 403 and r.json()["detail"] == "AGENT_CREDENTIAL_REVOKED"
    g.assert_nothing_happened()
    assert g.execute(m, key=KEY_A2, idem="k").json()["status"] == "EXECUTED"      # rotated key


# ---- the script ----

def _script(monkeypatch, path, *args):
    monkeypatch.setattr(sys, "argv", ["x", "--config", str(path), *args])
    with pytest.raises(SystemExit) as done:
        runpy.run_path("scripts/generate_agent_credential.py", run_name="__main__")
    return done.value.code


@pytest.fixture
def registry_file(tmp_path):
    path = tmp_path / "agents.json"
    path.write_text(json.dumps({"agents": [
        {"credential_id": "cred-1", "tenant_id": "t", "principal_id": "agent/x",
         "key_sha256": hash_agent_key("k"), "status": "active"}]}))
    return path


def _status(path):
    return json.loads(path.read_text())["agents"][0]["status"]


def test_the_script_says_when_running_services_were_not_told(registry_file, monkeypatch, capsys):
    monkeypatch.delenv("MCC_REVOCATION_BACKEND", raising=False)
    assert _script(monkeypatch, registry_file, "--revoke", "cred-1") == 0
    assert "Running services still accept it" in capsys.readouterr().out
    assert _status(registry_file) == "revoked"


needs_redis = pytest.mark.skipif(
    not __import__("os").path.exists(REDIS_SERVER_BIN), reason="redis-server is not installed")


@pytest.fixture
def redis_env(monkeypatch):
    server = RealRedisServer().start()
    monkeypatch.setenv("MCC_REVOCATION_BACKEND", "redis")
    monkeypatch.setenv("MCC_REDIS_URL", server.url)
    yield server
    server.kill()


@needs_redis
def test_the_script_reaches_running_services(registry_file, redis_env, monkeypatch, capsys):
    from mcc_core.agent_signature import agent_revocations_from_env
    assert run(agent_revocations_from_env().check("cred-1")) == RevocationStatus.ACTIVE
    assert _script(monkeypatch, registry_file, "--revoke", "cred-1") == 0
    assert run(agent_revocations_from_env().check("cred-1")) == RevocationStatus.REVOKED
    redis_env.kill()
    assert _script(monkeypatch, registry_file, "--revoke", "cred-1") == 3
    assert "STILL ACCEPT" in capsys.readouterr().err


# ---- several services, real HTTP, real Redis ----

@needs_redis
def test_one_revocation_stops_the_agent_on_every_service_at_once(redis_env, tmp_path):
    from examples._demo_server import DemoServer, free_port
    from tests._egress_harness import EgressHarness

    dep = Deployment()
    first, second = dep.gateway(), dep.gateway()
    agents = tmp_path / "egress-agents.json"
    agents.write_text(json.dumps({"agents": [
        {"credential_id": "cred-a-1", "tenant_id": "governed-agent-demo", "principal_id": "agent/egress",
         "key_sha256": hash_agent_key(KEY_A), "status": "active"}]}))
    egress = EgressHarness(require_consensus=False, env={
        "MCC_AGENT_CREDENTIALS_CONFIG": str(agents), "MCC_REVOCATION_BACKEND": "redis",
        "MCC_REDIS_URL": redis_env.url})
    servers, targets = [], []
    for app, method, path in ((first.client.app, "GET", "/approvals/none"),
                              (second.client.app, "GET", "/approvals/none"),
                              (egress.app, "POST", "/v1/http/execute")):
        port = free_port()
        servers.append(DemoServer(app, port))
        servers[-1].start()
        targets.append((method, f"http://127.0.0.1:{port}{path}"))
    seen, stop = [], threading.Event()

    def traffic(index, method, url):
        with httpx.Client(timeout=10, headers={"x-api-key": KEY_A}) as client:
            while not stop.is_set():
                started = time.monotonic()
                status = client.request(method, url, **({"json": {}} if method == "POST" else {})).status_code
                seen.append((index, started, time.monotonic(), status))

    threads = [threading.Thread(target=traffic, args=(i, *t)) for i, t in enumerate(targets) for _ in range(3)]
    try:
        for t in threads:
            t.start()
        time.sleep(1.0)
        base = targets[0][1].rsplit("/approvals", 1)[0]
        # The revocation takes effect when the list is written, somewhere
        # between sending this request and receiving its answer. "Before" is
        # therefore only what was answered before it was sent, "after" only
        # what started after its answer (a request in flight across the write
        # may get either answer).
        sent = time.monotonic()
        r = httpx.post(f"{base}/agents/credentials/cred-a-1/revoke", headers=first.op, timeout=10)
        done = time.monotonic()
        assert r.status_code == 200 and r.json()["shared"] is True
        time.sleep(1.0)
        stop.set()
        for t in threads:
            t.join(timeout=15)

        for index in range(3):
            before = [s for i, _, answered, s in seen if i == index and answered < sent]
            after = [s for i, started, _, s in seen if i == index and started > done]
            assert before and 403 not in before and 503 not in before, (index, set(before))
            assert len(after) > 5 and set(after) == {403}, (index, set(after))

        def b_status():
            return httpx.get(targets[1][1], headers={"x-api-key": KEY_B}, timeout=10).status_code
        assert b_status() not in (401, 403, 503)              # another agent is unaffected
        redis_env.kill()
        assert b_status() == 503                              # nobody can say who is revoked
    finally:
        stop.set()
        for s in servers:
            s.stop()


def test_the_shared_fixture_really_contains_the_credentials():
    assert make_registry().has_credential("cred-a") and "cred-a" in KEYS
