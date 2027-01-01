"""Operators sign their requests; the shared operator key is gone where they do.

The shared key approved for whoever had a copy, the gateway had one itself, and
the audit chain could not say who had used it.
"""
from __future__ import annotations

import asyncio
import json
import os
import runpy
import sys

import pytest

from mcc_client.request_signing import (
    OPERATOR_SIGNATURE_HEADER,
    OperatorRequestSigner,
    RequestSigner,
)
from mcc_core import InMemoryNonceRegistry, InMemoryRevocationRegistry, SigningKey
from mcc_core.agent_identity import AgentCredentialConfigError, AgentCredentialRegistry
from mcc_core.agent_signature import AgentRequestVerifier, install_agent_auth
from mcc_core.operator_signature import (
    REQUEST_TYPE,
    OperatorAuthMiddleware,
    install_operator_auth,
    signed_operator,
)
from tests.test_agent_signature import FakeApp

run = asyncio.run
AUD, TENANT = "gateway-1", "tenant-A"
ANNA, AGENT = "operator/anna", "agent/payments-bot"
KEYS = {c: SigningKey.generate(c) for c in ("op-anna", "op-old", "op-elsewhere", "agent-1", "stranger")}


def entry(cid, principal, *, tenant=TENANT, status="active", key=None):
    return {"credential_id": cid, "tenant_id": tenant, "principal_id": principal, "status": status,
            "public_key": KEYS[key or cid].public_key_b64()}


OPERATORS = [entry("op-anna", ANNA), entry("op-old", "operator/old", status="revoked"),
             entry("op-elsewhere", "operator/other", tenant="tenant-B")]
AGENTS = [entry("agent-1", AGENT)]


def signer(cid="op-anna", *, kind=OperatorRequestSigner, audience=AUD, key=None):
    return kind(credential_id=cid, audience=audience, sign=KEYS[key or cid]._private_key.sign)


@pytest.fixture
def operators_file(tmp_path):
    path = tmp_path / "operators.json"
    path.write_text(json.dumps({"operators": OPERATORS}))
    return path


# ---- the header ----

class App:
    def __init__(self):
        self.revocations, self.seen = InMemoryRevocationRegistry(), []
        self.asgi = OperatorAuthMiddleware(
            self._inner, revocations=self.revocations, verifier=AgentRequestVerifier(
                registry=AgentCredentialRegistry(OPERATORS), audience=AUD,
                nonce_registry=InMemoryNonceRegistry(), request_type=REQUEST_TYPE))

    async def _inner(self, scope, receive, send):
        self.seen.append((signed_operator(scope, tenant_id=TENANT), (await receive())["body"]))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    def send(self, headers, *, path="/approvals/1/approve", body=b"{}"):
        out, messages = [], [{"type": "http.request", "body": body, "more_body": False}]

        async def receive():
            return messages.pop(0) if messages else {"type": "http.disconnect"}

        async def send(m):
            out.append(m)
        run(self.asgi({"type": "http", "method": "POST", "path": path, "raw_path": path.encode(),
                       "query_string": b"",
                       "headers": [(k.lower().encode(), v.encode()) for k, v in headers]}, receive, send))
        return out[0]["status"], json.loads(out[1]["body"]).get("detail")


def headers(s=None, *, path="/approvals/1/approve", body=b"{}"):
    return list((s or signer()).headers("POST", path, body).items())


def test_a_signed_request_names_its_operator_once():
    app, h = App(), headers()
    assert app.send(h) == (200, None)
    assert app.seen == [(ANNA, b"{}")]
    assert app.send(h) == (401, "AGENT_SIGNATURE_REPLAYED")
    assert len(app.seen) == 1


def test_without_the_header_nobody_is_an_operator():
    app = App()
    assert app.send([("x-operator-key", "anything")]) == (200, None)
    assert app.seen == [(None, b"{}")]                       # the route refuses


@pytest.mark.parametrize("case, error", [
    ("other_route", "AGENT_SIGNATURE_WRONG_REQUEST"), ("other_body", "AGENT_SIGNATURE_WRONG_BODY"),
    ("other_deployment", "AGENT_SIGNATURE_WRONG_AUDIENCE"), ("other_key", "AGENT_SIGNATURE_INVALID"),
    ("unknown", "AGENT_SIGNATURE_INVALID"), ("as_agent", "AGENT_SIGNATURE_MALFORMED"),
    ("twice", "OPERATOR_CREDENTIALS_AMBIGUOUS"), ("garbage", "AGENT_SIGNATURE_MALFORMED"),
])
def test_a_signature_for_anything_else_is_refused(case, error):
    h = {
        "other_route": lambda: headers(path="/approvals/2/approve"),
        "other_body": lambda: headers(body=b'{"review_digest":"x"}'),
        "other_deployment": lambda: headers(signer(audience="gateway-2")),
        "other_key": lambda: headers(signer(key="stranger")),
        "unknown": lambda: headers(signer("stranger")),
        # The operator's own key, but a statement of an agent request.
        "as_agent": lambda: [(OPERATOR_SIGNATURE_HEADER, v) for _, v in headers(signer(kind=RequestSigner))],
        "twice": lambda: headers() + headers(),
        "garbage": lambda: [(OPERATOR_SIGNATURE_HEADER, "x")],
    }[case]()
    app = App()
    assert app.send(h) == (401, error)
    assert app.seen == []


def test_revoked_operators():
    app = App()
    assert app.send(headers(signer("op-old"))) == (403, "AGENT_CREDENTIAL_REVOKED")
    run(app.revocations.revoke("op-anna"))
    assert app.send(headers()) == (403, "AGENT_CREDENTIAL_REVOKED")

    async def unreadable(_id):
        return "UNAVAILABLE"
    app.revocations.check = unreadable
    assert app.send(headers()) == (503, "AGENT_REVOCATION_UNAVAILABLE")
    assert app.seen == []


def test_an_operator_of_another_tenant_is_nobody_here():
    app = App()
    assert app.send(headers(signer("op-elsewhere"))) == (200, None)
    assert app.seen == [(None, b"{}")]


# ---- configuration ----

def install(path, *, operator_key="", agents=AGENTS, **env):
    app = FakeApp()
    env = {"MCC_OPERATOR_CREDENTIALS_CONFIG": str(path), "MCC_AGENT_SIGNATURE_AUDIENCE": AUD, **env}
    return app, install_operator_auth(app, operator_key=operator_key, env=env,
                                      agents=AgentCredentialRegistry(agents))


def test_routes_share_one_registry_nonce_store_and_revocation_list(operators_file):
    app, operators = install(operators_file)
    env = {"MCC_AGENT_SIGNATURE_AUDIENCE": AUD}
    assert install_operator_auth(app, operator_key="", agents=None, env=env) is operators
    install_agent_auth(app, AgentCredentialRegistry(AGENTS), env=env)
    assert len(app.added) == 2 and app.added[0]["revocations"] is app.added[1]["revocations"]


def test_a_shared_operator_key_next_to_signing_operators_refuses_to_start(operators_file):
    with pytest.raises(AgentCredentialConfigError, match="shared operator key"):
        install(operators_file, operator_key="op-key")


@pytest.mark.parametrize("agents", [
    [entry("agent-1", ANNA)], [entry("op-anna", AGENT, key="agent-1")], [entry("agent-1", AGENT, key="op-anna")],
], ids=["principal", "credential-id", "key"])
def test_nobody_is_an_agent_and_an_operator(operators_file, agents):
    with pytest.raises(AgentCredentialConfigError, match="approve its own"):
        install(operators_file, agents=agents)


@pytest.mark.parametrize("config", [
    {"operators": []}, {"agents": OPERATORS}, {"operators": OPERATORS, "agents": []}, [], "x",
    {"operators": [{**{k: v for k, v in OPERATORS[0].items() if k != "public_key"}, "key_sha256": "a" * 64}]},
    {"operators": [OPERATORS[0], OPERATORS[0]]},
], ids=["empty", "agents-file", "both", "list", "string", "bearer", "duplicate"])
def test_an_unusable_registry_refuses_to_start(tmp_path, config):
    path = tmp_path / "operators.json"
    path.write_text(json.dumps(config))
    with pytest.raises(AgentCredentialConfigError):
        install(path)


def test_missing_settings_refuse_to_start(operators_file, tmp_path):
    with pytest.raises(AgentCredentialConfigError, match="AUDIENCE"):
        install(operators_file, MCC_AGENT_SIGNATURE_AUDIENCE="")
    with pytest.raises(AgentCredentialConfigError, match="cannot load"):
        install(tmp_path / "absent.json")
    # Enforcement: the operators registry must be a signed bundle (F2), which
    # is checked when the registry is loaded, before any other setting.
    from mcc_core.registry_bundle import RegistryBundleError
    with pytest.raises(RegistryBundleError, match="signed bundle"):
        install(operators_file, MCC_DEPLOYMENT_MODE="enforcement")


def _script(monkeypatch, path, *args):
    monkeypatch.setattr(sys, "argv", ["x", "--config", str(path), *args])
    with pytest.raises(SystemExit) as done:
        runpy.run_path("scripts/generate_agent_credential.py", run_name="__main__")
    return done.value.code


def test_the_registration_script(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("MCC_REVOCATION_BACKEND", raising=False)
    path = tmp_path / "operators.json"
    who = ("--tenant-id", TENANT, "--principal-id", ANNA, "--credential-id", "op-anna")
    assert _script(monkeypatch, path, "--operator", *who) == 2                      # no bearer operators
    assert not path.exists()
    public = ("--public-key", KEYS["op-anna"].public_key_b64())
    assert _script(monkeypatch, path, "--operator", *who, *public) == 0
    assert _script(monkeypatch, path, *who) == 2                                    # not an agents file
    _, operators = install(path)
    assert operators.resolve_credential_id("op-anna").agent.principal_id == ANNA
    assert _script(monkeypatch, path, "--revoke", "op-anna") == 0
    _, operators = install(path)
    assert operators.resolve_credential_id("op-anna").agent is None


def test_a_credential_file_is_for_one_signer(tmp_path):
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    pem = KEYS["op-anna"]._private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode().strip()
    good = {"tenant_id": TENANT, "principal_id": ANNA, "credential_id": "op-anna", "signing_key": pem}
    path = tmp_path / "credential.json"
    path.write_text(json.dumps(good))
    loaded = OperatorRequestSigner.from_credential_file(str(path), audience=AUD)
    assert loaded.principal_id == ANNA
    assert App().send(headers(loaded)) == (200, None)
    for bad in ({**good, "api_key": "k"}, {**good, "signing_key": "x"}, {**good, "principal_id": ""}, []):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            OperatorRequestSigner.from_credential_file(str(path), audience=AUD)


# ---- the gateway ----

@pytest.fixture
def gateway(operators_file, monkeypatch):
    """The real approval and mandate routes with signing operators."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from gateway.governance_api import mount_approval_routes, mount_mandate_routes
    from mcc_core import AuditLog
    from tests.test_v05_agent_identity_http import SHARED, Deployment
    monkeypatch.setenv("MCC_OPERATOR_CREDENTIALS_CONFIG", str(operators_file))
    monkeypatch.setenv("MCC_AGENT_SIGNATURE_AUDIENCE", AUD)
    dep = Deployment()
    with monkeypatch.context() as m:                         # its own app keeps the shared key
        m.delenv("MCC_OPERATOR_CREDENTIALS_CONFIG")
        g = dep.gateway()
    g.approvals.audit = AuditLog(g.audit_path)
    app = FastAPI()
    for mount in (mount_mandate_routes, mount_approval_routes):
        mount(app, g.service, api_key=SHARED[TENANT], operator_key="", tenant_id=TENANT,
              agent_credentials=dep.registry)
    g.client = TestClient(app, raise_server_exceptions=False)
    return g


def _operator_request(g, method, path, body=None, *, by=None, extra=None):
    request = g.client.build_request(method, path, json=body, headers=extra)
    if by is not None:
        by.sign_httpx(request)
    return g.client.send(request)


def _records(g, kind):
    if not os.path.exists(g.audit_path):
        return []
    with open(g.audit_path) as f:
        return [r for r in map(json.loads, f) if r.get("kind") == kind]


def test_only_a_signing_operator_approves_and_the_audit_chain_names_them(gateway):
    from tests.test_v05_agent_identity_http import KEY_A
    g = gateway
    rid = g.create_approval(key=KEY_A).json()["request_id"]
    approve = f"/approvals/{rid}/approve"
    for by, extra in ((None, None), (None, {"x-operator-key": g.op["x-operator-key"]}),
                      (None, {"x-operator-key": ""}), (None, {"x-api-key": KEY_A}),
                      (signer("op-elsewhere"), None)):
        r = _operator_request(g, "POST", approve, {}, by=by, extra=extra)
        assert (r.status_code, r.json()["detail"]) == (403, "OPERATOR_SIGNATURE_REQUIRED")
    for by in (signer("op-old"), signer(key="stranger"), signer(audience="gateway-2")):
        assert _operator_request(g, "POST", approve, {}, by=by).status_code in (401, 403)
    assert g.state(rid) == "PENDING" and _records(g, "approval_decision") == []

    view = _operator_request(g, "GET", f"/approvals/{rid}/review", by=signer())
    assert view.status_code == 200
    r = _operator_request(g, "POST", approve, {"review_digest": view.json()["review_digest"]}, by=signer())
    assert r.status_code == 200 and r.json()["state"] == "APPROVED", r.text
    (record,) = _records(g, "approval_decision")
    assert record["decision"] == "APPROVE_AUTHORIZED" and record["operator"] == ANNA
    assert g.execute(r.json()["mandate"], key=KEY_A, route="approval", rid=rid).json()["status"] == "EXECUTED"


def test_deny_and_revocations_are_signed_and_named_too(gateway):
    from tests.test_v05_agent_identity_http import KEY_A
    g = gateway
    rid = g.create_approval(key=KEY_A).json()["request_id"]
    assert _operator_request(g, "POST", f"/approvals/{rid}/deny").status_code == 403
    assert _operator_request(g, "POST", f"/approvals/{rid}/deny", by=signer()).status_code == 200
    assert _records(g, "approval_decision")[-1]["operator"] == ANNA
    for path in ("/mandates/m-1/revoke", "/trust/keys/k/revoke", "/trust/issuers/i/disable"):
        assert _operator_request(g, "POST", path).status_code == 403
        assert _operator_request(g, "POST", path, by=signer()).status_code == 200
    # An operator's own credential is revoked like an agent's, from the next request on.
    assert _operator_request(g, "POST", "/agents/credentials/op-anna/revoke", by=signer()).status_code == 200
    assert _records(g, "agent_credential_revoked")[-1]["operator"] == ANNA
    r = _operator_request(g, "GET", "/trust", by=signer())
    assert (r.status_code, r.json()["detail"]) == (403, "AGENT_CREDENTIAL_REVOKED")


def test_the_sdk_approves_with_a_signature(gateway):
    from examples._demo_server import DemoServer, free_port
    from mcc_client import MCCClient
    from tests.test_v05_agent_identity_http import KEY_A
    g = gateway
    rid = g.create_approval(key=KEY_A).json()["request_id"]
    port = free_port()
    server = DemoServer(g.client.app, port)
    server.start()
    try:
        with MCCClient(f"http://127.0.0.1:{port}", operator_signer=signer()) as operator:
            assert operator.approve(rid).mandate
    finally:
        server.stop()
    with pytest.raises(ValueError):
        MCCClient("http://x", operator_key="k", operator_signer=signer())


def test_a_shared_operator_key_still_works_where_no_operator_is_registered():
    from tests.test_v05_agent_identity_http import KEY_A, Deployment
    g = Deployment().gateway()
    rid = g.create_approval(key=KEY_A).json()["request_id"]
    for value in ("", "wrong", "op-tenant-B"):
        r = g.client.post(f"/approvals/{rid}/approve", headers={"x-operator-key": value})
        assert (r.status_code, r.json()["detail"]) == (403, "INVALID_OPERATOR_KEY")
    assert g.client.post(f"/approvals/{rid}/approve", headers=g.op).status_code == 200


# ---- the egress proxy ----

def test_egress_proxy_operators(tmp_path):
    from tests._egress_harness import EgressHarness
    path = tmp_path / "operators.json"
    path.write_text(json.dumps({"operators": [entry("op-anna", ANNA, tenant="governed-agent-demo")]}))
    env = {"MCC_OPERATOR_CREDENTIALS_CONFIG": str(path), "MCC_AGENT_SIGNATURE_AUDIENCE": AUD}
    with pytest.raises(AgentCredentialConfigError, match="shared operator key"):
        EgressHarness(require_consensus=False, env=env)
    hz = EgressHarness(require_consensus=False, env=env, operator_key="")
    call = dict(method="POST", url=hz.url("/charge"), body={"amount": 10}, actor="agent/intern",
                transaction_id="t-1", idempotency_key="i-1")
    rid = hz.post(**call).json()["approval_request_id"]
    assert hz.approve(rid).json()["detail"] == "OPERATOR_SIGNATURE_REQUIRED"
    assert not hz.post(**call, approval_id=rid).json()["executed"]
    r = _operator_request(hz, "POST", f"/v1/approvals/{rid}/approve", {}, by=signer())
    assert r.status_code == 200 and r.json()["approved"] is True
    assert hz.post(**call, approval_id=rid).json()["executed"] is True
    assert len(hz.seen) == 1
