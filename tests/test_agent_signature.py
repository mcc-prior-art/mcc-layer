"""Agents that sign their requests: a copied credential is no longer a copied
identity.

The first part drives the middleware itself; the second real HTTP services with
the real SDK client (gateway mandate route, gateway /evaluate, egress proxy,
main.py, Pilot Execution API).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time

import httpx
import pytest

from mcc_client.request_signing import SIGNATURE_HEADER, RequestSigner
from mcc_core import InMemoryNonceRegistry, SigningKey
from mcc_core.agent_identity import AgentCredentialConfigError, AgentCredentialRegistry, hash_agent_key
from mcc_core.agent_signature import (
    MAX_BODY_BYTES,
    AgentRequestVerifier,
    AgentAuthMiddleware,
    install_agent_auth,
    resolve_caller,
)
from mcc_core.mandate import InMemoryRevocationRegistry
from mcc_core.signing import canonical_bytes
from mcc_core.trusted_time import TimeTrustError
from tests._agent_credentials import AGENT_SIGNATURE_AUDIENCE, signing_agent_key

run = asyncio.run
AUD, TENANT, A, B = "gateway-1", "tenant-A", "agent/payments-bot", "agent/intern"
KEYS = {c: SigningKey.generate(c) for c in ("cred-a", "cred-b", "cred-old", "cred-other")}
BODY, TARGET, NOW = b'{"amount":1}', "/mandates/execute", 1_900_000_000


def entry(cid, principal, *, tenant=TENANT, status="active", **proof):
    return {"credential_id": cid, "tenant_id": tenant, "principal_id": principal, "status": status,
            **(proof or {"public_key": KEYS[cid].public_key_b64()})}


def make_registry():
    return AgentCredentialRegistry([
        entry("cred-a", A), entry("cred-b", B), entry("cred-old", A, status="revoked"),
        entry("cred-other", A, tenant="tenant-B"),
        entry("cred-bearer", "agent/bearer", key_sha256=hash_agent_key("bearer-key"))])


class Clock:
    now_value = NOW

    async def now(self):
        if self.now_value is None:
            raise TimeTrustError("CLOCK_UNTRUSTED", "test")
        return self.now_value


class App:
    """The middleware in front of an application that reports who called."""

    def __init__(self, nonces=None, revocations=None):
        self.registry, self.clock, self.calls = make_registry(), Clock(), []
        self.revocations = revocations or InMemoryRevocationRegistry()
        self.asgi = AgentAuthMiddleware(
            self._inner, registry=self.registry, revocations=self.revocations,
            verifier=AgentRequestVerifier(
                registry=self.registry, audience=AUD, nonce_registry=nonces or InMemoryNonceRegistry(),
                time_source=self.clock))

    async def _inner(self, scope, receive, send):
        body = (await receive())["body"]
        key = dict(scope["headers"]).get(b"x-api-key", b"").decode() or None
        self.calls.append((resolve_caller(self.registry, scope, key, tenant_id=TENANT), body))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def asend(self, *signatures, body=BODY, target=TARGET, method="POST", headers=(), chunks=1):
        path, _, query = target.partition("?")
        n = max(1, -(-len(body) // chunks))
        parts = [body[i:i + n] for i in range(0, len(body), n)] or [b""]
        messages = [{"type": "http.request", "body": p, "more_body": i < len(parts) - 1}
                    for i, p in enumerate(parts)]
        out = []

        async def receive():
            return messages.pop(0) if messages else {"type": "http.disconnect"}

        async def send(m):
            out.append(m)
        await self.asgi({"type": "http", "method": method, "path": path, "raw_path": path.encode(),
                         "query_string": query.encode(),
                         "headers": [(b"mcc-agent-signature", s.encode()) for s in signatures]
                         + list(headers)}, receive, send)
        return out[0]["status"], json.loads(out[1]["body"]).get("detail")

    def send(self, *a, **kw):
        return run(self.asend(*a, **kw))


def signature(cred="cred-a", *, key=None, **over):
    args = dict(audience=AUD, method="POST", target=TARGET, body=BODY, now=NOW, jti="j" * 24)
    args.update(over)
    return encoded((key or KEYS[cred]).sign_token({
        "typ": "mcc-agent-request/1", "aud": args["audience"], "method": args["method"],
        "target": args["target"], "body_sha256": "sha256:" + hashlib.sha256(args["body"]).hexdigest(),
        "iat": args["now"], "exp": args["now"] + args.get("lifetime", 30), "jti": args["jti"]}))


def encoded(claims) -> str:
    return base64.urlsafe_b64encode(canonical_bytes(claims)).decode()


def decoded(value) -> dict:
    return json.loads(base64.urlsafe_b64decode(value))


def test_a_signed_request_identifies_its_agent_and_reaches_the_app_unchanged():
    app = App()
    body = b'{"x":"' + b"y" * 5000 + b'"}'
    assert app.send(signature(body=body), body=body, chunks=7) == (200, None)
    (caller, received), = app.calls
    assert caller.agent.principal_id == A and caller.agent.credential_id == "cred-a"
    assert received == body


def test_the_sdk_and_the_server_agree(tmp_path):
    from cryptography.hazmat.primitives import serialization as s
    pem = tmp_path / "agent.pem"
    pem.write_bytes(KEYS["cred-a"]._private_key.private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
    app = App()
    app.clock.now_value = int(time.time())
    signer = RequestSigner.from_pem_file(str(pem), credential_id="cred-a", audience=AUD)
    first, second = (signer.headers("POST", TARGET, BODY)[SIGNATURE_HEADER] for _ in range(2))
    assert app.send(first) == app.send(second) == (200, None)


@pytest.mark.parametrize("request_, error", [
    (dict(body=b'{"amount":9}'), "AGENT_SIGNATURE_WRONG_BODY"),
    (dict(body=BODY + b" "), "AGENT_SIGNATURE_WRONG_BODY"),
    (dict(target="/approvals"), "AGENT_SIGNATURE_WRONG_REQUEST"),
    (dict(target=TARGET + "?mode=observe"), "AGENT_SIGNATURE_WRONG_REQUEST"),
    (dict(target="/mandates/%65xecute"), "AGENT_SIGNATURE_WRONG_REQUEST"),
    (dict(method="PUT"), "AGENT_SIGNATURE_WRONG_REQUEST"),
], ids=["body", "body-space", "route", "query", "encoded-path", "method"])
def test_a_captured_signature_fits_no_other_request(request_, error):
    app = App()
    assert app.send(signature(), **request_) == (401, error)
    assert app.calls == []
    assert app.send(signature()) == (200, None)          # the attempt used nothing up


def test_a_captured_request_works_once():
    app, s = App(), signature()
    assert app.send(s) == (200, None)
    assert app.send(s) == (401, "AGENT_SIGNATURE_REPLAYED")
    assert app.send(signature(jti="k" * 24)) == (200, None)
    assert app.send(signature("cred-b")) == (200, None)      # ids are per credential
    assert len(app.calls) == 3


def test_concurrent_copies_of_one_request_have_one_winner():
    app, s = App(), signature()

    async def go():
        return await asyncio.gather(*(app.asend(s) for _ in range(20)))
    assert sorted(status for status, _ in run(go())) == [200] + [401] * 19


def test_a_replay_is_refused_for_as_long_as_the_signature_is_valid():
    ttls = []

    class Recording(InMemoryNonceRegistry):
        async def consume(self, nonce, ttl_seconds=0):
            ttls.append(ttl_seconds)
            return await super().consume(nonce, ttl_seconds)
    app = App(Recording())
    assert app.send(signature(now=NOW + 5, lifetime=60))[0] == 200    # the longest-lived accepted one
    accepted_until = NOW + 5 + 60 + 5
    assert ttls[0] >= accepted_until - NOW


@pytest.mark.parametrize("over, error", [
    (dict(audience="gateway-2"), "AGENT_SIGNATURE_WRONG_AUDIENCE"),
    (dict(now=NOW - 60), "AGENT_SIGNATURE_EXPIRED"),
    (dict(now=NOW + 60), "AGENT_SIGNATURE_EXPIRED"),
    (dict(lifetime=61), "AGENT_SIGNATURE_LIFETIME"),
    (dict(lifetime=0), "AGENT_SIGNATURE_LIFETIME"),
    (dict(lifetime=-5), "AGENT_SIGNATURE_LIFETIME"),
    (dict(jti="short"), "AGENT_SIGNATURE_MALFORMED"),
    (dict(jti="a:b" * 8), "AGENT_SIGNATURE_MALFORMED"),
    (dict(key=SigningKey.generate("cred-a")), "AGENT_SIGNATURE_INVALID"),
    (dict(key=SigningKey.generate("nobody")), "AGENT_SIGNATURE_INVALID"),
    (dict(key=SigningKey.generate("cred-bearer")), "AGENT_SIGNATURE_INVALID"),
], ids=str)
def test_a_wrong_signature_is_refused(over, error):
    app = App()
    assert app.send(signature(**over)) == (401, error)
    assert app.calls == []


def test_every_signed_field_is_covered():
    good = decoded(signature())
    for name in set(good) - {"sig"}:
        changed = {**good, name: good[name] + 1 if isinstance(good[name], int) else good[name] + "x"}
        app = App()
        assert app.send(encoded(changed))[0] == 401, name
        assert app.calls == []


def test_another_agents_name_on_ones_own_signature_is_refused():
    claims = {k: v for k, v in decoded(signature("cred-b")).items() if k not in ("sig", "kid")}
    forged = KEYS["cred-b"].sign_token(claims)
    forged["kid"] = "cred-a"
    assert App().send(encoded(forged)) == (401, "AGENT_SIGNATURE_INVALID")


def test_other_artifacts_signed_by_the_same_key_are_not_requests():
    claims = {k: v for k, v in decoded(signature()).items() if k not in ("sig", "kid")}
    token = KEYS["cred-a"].sign_token({**claims, "typ": "something-else"})
    assert App().send(encoded(token)) == (401, "AGENT_SIGNATURE_MALFORMED")


@pytest.mark.parametrize("value", [
    "", "x", "!!!!", base64.b64encode(b"[]").decode(), base64.b64encode(b"\xff").decode(),
    base64.b64encode(b"[" * 3000).decode(), "é"], ids=range(7))
def test_garbage_is_refused_without_an_error(value):
    app = App()
    status, detail = app.send(value)
    assert status == 401 and detail == "AGENT_SIGNATURE_MALFORMED" and app.calls == []


def test_only_one_encoding_of_a_signature_is_accepted():
    claims = decoded(signature())
    spaced = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode()).decode()
    doubled = base64.urlsafe_b64encode(
        canonical_bytes(claims).replace(b'{"aud"', b'{"aud":"x","aud"', 1)).decode()
    wrong_types = [encoded({**claims, "iat": float(NOW)}), encoded({**claims, "exp": True}),
                   encoded({**claims, "extra": 1})]
    for value in (spaced, doubled, *wrong_types):
        assert App().send(value) == (401, "AGENT_SIGNATURE_MALFORMED")


def test_two_credentials_on_one_request_are_refused():
    app = App()
    assert app.send(signature(), signature("cred-b"))[1] == "AGENT_CREDENTIALS_AMBIGUOUS"
    assert app.send(signature(), headers=[(b"X-Api-Key", b"bearer-key")])[1] == "AGENT_CREDENTIALS_AMBIGUOUS"
    assert app.calls == []


def test_revoked_and_other_tenant_signers():
    app = App()
    assert app.send(signature("cred-old")) == (403, "AGENT_CREDENTIAL_REVOKED")
    app.send(signature("cred-other"))
    assert app.calls[-1][0].error == "AGENT_CREDENTIAL_WRONG_TENANT"


def test_an_unavailable_clock_or_replay_registry_refuses():
    class Down(InMemoryNonceRegistry):
        async def consume(self, nonce, ttl_seconds=0):
            return False
    assert App(Down()).send(signature())[0] == 401
    app = App()
    app.clock.now_value = None
    # Refused, as "cannot check now" (503), not as a bad signature (401).
    assert app.send(signature()) == (503, "AGENT_SIGNATURE_CLOCK_UNTRUSTED")


def test_an_oversized_signed_body_is_refused():
    body = b"x" * (MAX_BODY_BYTES + 1)
    app = App()
    assert app.send(signature(body=body), body=body, chunks=4) == (413, "REQUEST_TOO_LARGE")
    assert app.calls == []


def test_a_bearer_request_passes_through_and_no_key_stands_in_for_a_signer():
    app = App()
    app.send(headers=[(b"x-api-key", b"bearer-key")])
    assert app.calls[-1][0].agent.principal_id == "agent/bearer"
    for guess in ("cred-a", KEYS["cred-a"].public_key_b64(), "None", ""):
        app.send(headers=[(b"x-api-key", guess.encode())])
        assert app.calls[-1][0].agent is None


def test_an_identity_verified_against_another_registry_is_not_used():
    other, agent = make_registry(), make_registry().resolve_credential_id("cred-a").agent
    scope = {"mcc.signed_agent": (other, agent)}
    assert resolve_caller(make_registry(), scope, None).agent is None
    assert resolve_caller(other, scope, None).agent is agent


# ---- registry and startup ----

@pytest.mark.parametrize("bad", [
    "", "not base64", base64.b64encode(b"x" * 31).decode(), base64.b64encode(b"x" * 33).decode(),
    KEYS["cred-a"].public_key_b64() + "\n", 5, None,
    base64.b64encode(bytes(32)).decode(), base64.b64encode(b"\x01" + bytes(31)).decode(),
    base64.b64encode(b"\xec" + b"\xff" * 30 + b"\x7f").decode(),
    base64.b64encode(bytes.fromhex(
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")).decode()],
    ids=range(11))
def test_an_unusable_public_key_refuses_to_load(bad):
    with pytest.raises(AgentCredentialConfigError):
        AgentCredentialRegistry([entry("c", A, public_key=bad)])


def test_a_signing_credential_cannot_also_have_a_bearer_key():
    pub = KEYS["cred-a"].public_key_b64()
    for entries in ([entry("c", A, public_key=pub, key_sha256=hash_agent_key("k"))],
                    [entry("c1", A, public_key=pub), entry("c2", B, public_key=pub)],
                    [{k: v for k, v in entry("cred-a", A).items() if k != "public_key"}]):
        with pytest.raises(AgentCredentialConfigError):
            AgentCredentialRegistry(entries)


class FakeApp:
    def __init__(self):
        self.state, self.added = type("State", (), {})(), []

    def add_middleware(self, cls, **kw):
        self.added.append(kw)


def test_startup_configuration():
    registry, app = make_registry(), FakeApp()
    with pytest.raises(AgentCredentialConfigError, match="AUDIENCE"):
        install_agent_auth(app, registry, env={})
    env = {"MCC_AGENT_SIGNATURE_AUDIENCE": AUD}
    install_agent_auth(app, registry, env=env)
    install_agent_auth(app, registry, env=env)          # each route group calls it
    assert len(app.added) == 1
    with pytest.raises(AgentCredentialConfigError, match="two agent registries"):
        install_agent_auth(app, make_registry(), env=env)
    # Replay protection follows the deployment's rules: enforcement needs Redis.
    from mcc_core.nonce import NonceConfigError
    with pytest.raises(NonceConfigError):
        install_agent_auth(FakeApp(), registry, env={**env, "MCC_DEPLOYMENT_MODE": "enforcement"})


def test_bearer_keys_can_be_ruled_out():
    env = {"MCC_AGENT_SIGNATURE_AUDIENCE": AUD, "MCC_REQUIRE_SIGNED_AGENTS": "true"}
    with pytest.raises(AgentCredentialConfigError, match="cred-bearer"):
        install_agent_auth(FakeApp(), make_registry(), env=env)
    with pytest.raises(AgentCredentialConfigError):
        install_agent_auth(FakeApp(), None, env=env)
    with pytest.raises(AgentCredentialConfigError):
        install_agent_auth(FakeApp(), None, env={"MCC_REQUIRE_SIGNED_AGENTS": "ture"})
    app = FakeApp()
    install_agent_auth(app, AgentCredentialRegistry([
        entry("cred-a", A), entry("x", B, status="revoked", key_sha256=hash_agent_key("k"))]), env=env)
    assert len(app.added) == 1


def test_the_provisioning_script_registers_a_public_key(tmp_path, capsys):
    import runpy
    import sys
    path = tmp_path / "agents.json"
    pub, argv = KEYS["cred-a"].public_key_b64(), sys.argv
    sys.argv = ["x", "--config", str(path), "--tenant-id", TENANT, "--principal-id", A,
                "--credential-id", "cred-a", "--public-key", pub]
    try:
        with pytest.raises(SystemExit) as done:
            runpy.run_path("scripts/generate_agent_credential.py", run_name="__main__")
    finally:
        sys.argv = argv
    assert done.value.code == 0 and "agent key" not in capsys.readouterr().out
    registry = AgentCredentialRegistry.from_file(str(path))
    assert registry.resolve_credential_id("cred-a").agent.principal_id == A


# ---- real services ----

def _signer(cred="cred-a", audience=None):
    return RequestSigner(credential_id=cred, audience=audience or AGENT_SIGNATURE_AUDIENCE,
                         sign=KEYS[cred]._private_key.sign)


def _send(client, signer, method, url, body=None, *, tamper=None):
    """Sign with the SDK, optionally change the request afterwards, send."""
    request = client.build_request(method, url, json=body)
    signer.sign_httpx(request)
    if tamper is not None:
        request = client.build_request(method, url, json=tamper, headers={
            SIGNATURE_HEADER: request.headers[SIGNATURE_HEADER]})
    return client.send(request), request


def test_mandate_execution_needs_the_key_not_a_copy_of_the_traffic(monkeypatch):
    from tests.test_v05_agent_identity_http import ACTION, RESOURCE, TX, Deployment, payment
    monkeypatch.setenv("MCC_AGENT_SIGNATURE_AUDIENCE", AGENT_SIGNATURE_AUDIENCE)
    dep = Deployment()
    dep.registry = make_registry()
    g = dep.gateway()
    body = {"mandate": dep.mandate(), "actor": A, "action": ACTION, "resource": RESOURCE,
            "context": payment(), "transaction_id": TX, "idempotency_key": "k"}
    url = "/mandates/execute"

    r, _ = _send(g.client, _signer(), "POST", url, body, tamper={**body, "context": payment(amount=4999.0)})
    assert r.status_code == 401 and r.json()["detail"] == "AGENT_SIGNATURE_WRONG_BODY"
    r, _ = _send(g.client, _signer("cred-b"), "POST", url, body)      # B, with A's copied mandate
    assert "AGENT_PRINCIPAL_MISMATCH" in r.json()["reason"]
    r, _ = _send(g.client, _signer("cred-old"), "POST", url, body)
    assert r.status_code == 403
    r, _ = _send(g.client, _signer("cred-other"), "POST", url, body)
    assert r.status_code == 403 and r.json()["detail"] == "AGENT_CREDENTIAL_WRONG_TENANT"
    assert g.client.post(url, json=body).status_code == 401
    g.assert_nothing_happened()

    r, sent = _send(g.client, _signer(), "POST", url, body)
    assert r.json()["status"] == "EXECUTED", r.text
    captured = g.client.build_request("POST", url, content=sent.content, headers=sent.headers)
    r = g.client.send(captured)
    assert r.status_code == 401 and r.json()["detail"] == "AGENT_SIGNATURE_REPLAYED"
    assert len(g.calls) == 1


SIGNER = "agent/signer"


@pytest.fixture(scope="module")
def module_signer():
    """The signing agent in the registry of the module apps (tests/conftest.py)."""
    key = signing_agent_key()
    return lambda audience=AGENT_SIGNATURE_AUDIENCE: RequestSigner(
        credential_id=key.kid, audience=audience, sign=key._private_key.sign)


def _check_service(url, method, body, tampered, signer, *, ok):
    with httpx.Client(timeout=15) as client:
        r, _ = _send(client, signer("another-deployment"), method, url, body)
        assert r.status_code == 401, r.text
        if tampered is not None:
            r, _ = _send(client, signer(), method, url, body, tamper=tampered)
            assert r.status_code == 401, r.text
        r, sent = _send(client, signer(), method, url, body)
        assert r.status_code == 200 and ok(r.json()), r.text
        r = client.send(client.build_request(method, url, content=sent.content, headers=sent.headers))
        assert r.status_code == 401 and r.json()["detail"] == "AGENT_SIGNATURE_REPLAYED", r.text


def _serve(app):
    from examples._demo_server import DemoServer, free_port
    port = free_port()
    return DemoServer(app, port), f"http://127.0.0.1:{port}"


def test_gateway_evaluate_and_verify(module_signer):
    import gateway.app as gw
    from mcc_client import MCCClient
    server, base = _serve(gw.app)
    server.start()
    try:
        body = {"identity": SIGNER, "action": "unknown_action", "context": {}}
        _check_service(f"{base}/evaluate", "POST", body, {**body, "action": "send_payment"},
                       module_signer, ok=lambda out: out["decision"] == "DENY")
        _check_service(f"{base}/verify", "GET", None, None, module_signer, ok=lambda out: True)
        r, _ = _send(httpx.Client(), module_signer(), "POST", f"{base}/evaluate",
                     {**body, "identity": "agent/payments-bot"})
        assert r.status_code == 403 and "AGENT_PRINCIPAL_MISMATCH" in r.json()["detail"]
        with MCCClient(base, request_signer=module_signer()) as client:
            assert client.evaluate(actor_id=SIGNER, action="unknown_action").verdict.value == "DENY"
    finally:
        server.stop()


def test_main_evaluate(module_signer):
    import main
    server, base = _serve(main.app)
    server.start()
    try:
        body = {"session_id": "signer", "intent": "send_payment", "args": {"amount": 100}}
        _check_service(f"{base}/evaluate", "POST", body, {**body, "args": {"amount": 1}}, module_signer,
                       ok=lambda out: out["decision_token"]["sub"] == SIGNER)
    finally:
        server.stop()


def _registry_file(tmp_path, tenant, principal):
    path = tmp_path / "agents.json"
    path.write_text(json.dumps({"agents": [entry("cred-a", principal, tenant=tenant)]}))
    return str(path)


def test_egress_proxy(tmp_path):
    from tests._egress_harness import EgressHarness
    hz = EgressHarness(require_consensus=False, env={
        "MCC_AGENT_CREDENTIALS_CONFIG": _registry_file(tmp_path, "governed-agent-demo", "agent/egress"),
        "MCC_AGENT_SIGNATURE_AUDIENCE": AGENT_SIGNATURE_AUDIENCE})
    server, base = _serve(hz.app)
    server.start()
    try:
        body = {"method": "POST", "url": hz.url("/charge"), "body": {"amount": 10},
                "actor": "agent/egress", "resource": "acct-1", "transaction_id": "t", "idempotency_key": "i"}
        _check_service(f"{base}/v1/http/execute", "POST", body, {**body, "body": {"amount": 11}},
                       lambda *a: _signer("cred-a", *a), ok=lambda out: out["outcome"] == "ALLOW")
        assert len(hz.seen) == 1
    finally:
        server.stop()


def test_pilot_execution_api(monkeypatch):
    from fastapi import FastAPI

    from gateway.proposal_api import mount_proposal_routes
    from mcc_proposal import InMemoryProposalRegistry, MCCProposalService
    monkeypatch.setenv("MCC_AGENT_SIGNATURE_AUDIENCE", AGENT_SIGNATURE_AUDIENCE)
    app = FastAPI()
    mount_proposal_routes(app, MCCProposalService(proposals=InMemoryProposalRegistry()),
                          agent_credentials=make_registry())
    server, base = _serve(app)
    server.start()
    try:
        body = {"logical_operation_id": "op-1", "actor": A, "action": "create_ticket",
                "resource": "r", "payload": {"amount": 1}}
        _check_service(f"{base}/v1/proposals", "POST", body, {**body, "payload": {"amount": 2}},
                       lambda *a: _signer("cred-a", *a), ok=lambda out: True)
    finally:
        server.stop()
