"""The VoltAgent evaluator quorum and agents that sign their requests.

The quorum used to forward the agent's bearer key to the gateway. An agent that
signs has no such key, so it signs the quorum's ``/evaluate`` request itself.
The quorum then holds one question that it can ask once, and nothing that lets
it act as the agent.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from mcc_client.request_signing import SIGNATURE_HEADER, RequestSigner
from mcc_core import SigningKey

from examples._demo_server import DemoServer, free_port
from integrations.voltagent.mcc_side.evaluator_quorum import QuorumSettings, build_quorum_app
from pilot_notify import recorded_receipts
from tests._agent_credentials import AGENT_SIGNATURE_AUDIENCE as GATEWAY
from tests._notify_harness import API_KEY, TENANT_ID, NotifyPilotHarness

QUORUM = "test-quorum"
A, B = "agent/notify-bot", "agent/unknown"
KEYS = {A: SigningKey.generate("sign-a"), B: SigningKey.generate("sign-b")}


def signer(agent, audience):
    return RequestSigner(credential_id=KEYS[agent].kid, audience=audience,
                         sign=KEYS[agent]._private_key.sign)


def signed(agent, audience, path, body):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return {"content": raw, "headers": {"content-type": "application/json",
                                        **signer(agent, audience).headers("POST", path, raw)}}


def context(corr="c-1", **over):
    return {"recipient": "customer-1", "message": "готово ✓", "priority": 2, "channel": "email",
            "correlation_id": corr, **over}


def question(agent, ctx):
    return {"identity": agent, "actor_id": agent, "action": "send_notification",
            "resource_id": "crm", "context": ctx}


def vote(agent, ctx, *, nonce="n", asked=None, signed_by=None, audience=GATEWAY):
    """A vote request; ``asked`` replaces the question signed for the gateway."""
    raw = asked if isinstance(asked, str) else json.dumps(asked or question(agent, ctx))
    proof = signer(signed_by or agent, audience).headers("POST", "/evaluate", raw.encode())
    return {"actor": agent, "action": "send_notification", "resource": "crm", "context": ctx,
            "nonce": nonce, "evaluate_request": {"body": raw, "signature": proof[SIGNATURE_HEADER]}}


# ---- the real gateway behind the real quorum ----

class Stack:
    def __init__(self):
        self.harness = NotifyPilotHarness(signers=KEYS.items())
        self.gateway = self.harness.base_url
        self.app = build_quorum_app(self.harness.evaluators, self.settings(QUORUM))
        port = free_port()
        self.quorum, self.server = f"http://127.0.0.1:{port}", DemoServer(self.app, port)
        self.server.start()

    def settings(self, audience):
        return QuorumSettings({
            "MCC_QUORUM_GATEWAY_URL": self.gateway, "MCC_GATEWAY_API_KEY": API_KEY,
            "MCC_GATEWAY_TENANT_ID": TENANT_ID, "MCC_AGENT_SIGNATURE_AUDIENCE": audience,
            "MCC_AGENT_CREDENTIALS_CONFIG": self.harness.agent_registry_path})

    def ask_gateway(self, agent, path, body):
        return httpx.post(self.gateway + path, timeout=15, **signed(agent, GATEWAY, path, body))

    def ask_quorum(self, body, *, agent=A):
        return httpx.post(self.quorum + "/vote", timeout=15, **signed(agent, QUORUM, "/vote", body))

    def close(self):
        self.server.stop()
        self.harness.close()


@pytest.fixture(scope="module")
def stack():
    s = Stack()
    yield s
    s.close()


@pytest.mark.parametrize("priority, executed", [(2, 2), (9, 3)], ids=["allow", "constrain"])
def test_a_signing_agent_executes_through_the_quorum(stack, priority, executed):
    ctx, before = context(f"c-{priority}", priority=priority), len(recorded_receipts())
    decision = stack.ask_gateway(A, "/evaluate", question(A, ctx)).json()
    operation = {"actor": A, "action": "send_notification", "resource": "crm",
                 "context": decision["forward_context"]}
    challenge = stack.ask_gateway(A, "/consensus/challenge", operation).json()
    r = stack.ask_quorum(vote(A, ctx, nonce=challenge["nonce"]))
    assert r.status_code == 200 and len(r.json()["votes"]) == 3, r.text
    out = stack.ask_gateway(A, "/consensus/execute", {
        **operation, "votes": r.json()["votes"], "nonce": challenge["nonce"],
        "challenge_id": challenge["challenge_id"], "idempotency_key": f"op-{priority}"}).json()
    assert out["status"] == "EXECUTED", out
    receipts = recorded_receipts()[before:]
    assert [r["payload"]["priority"] for r in receipts] == [executed]


def test_three_separate_evaluators_make_a_quorum_and_two_do_not(stack):
    """One key per service, as in the composes."""
    servers, urls = [], []
    for n, key in enumerate(stack.harness.evaluators, 1):
        port = free_port()
        servers.append(DemoServer(build_quorum_app([key], stack.settings(f"evaluator-{n}")), port))
        servers[-1].start()
        urls.append(f"http://127.0.0.1:{port}/vote")

    def ask(url, ctx, nonce, audience):
        return httpx.post(url, timeout=15, **signed(A, audience, "/vote", vote(A, ctx, nonce=nonce)))
    try:
        for enough in (False, True):
            ctx = context(f"c-separate-{enough}")
            operation = {"actor": A, "action": "send_notification", "resource": "crm", "context": ctx}
            challenge = stack.ask_gateway(A, "/consensus/challenge", operation).json()
            votes = []
            for n, url in enumerate(urls[:3 if enough else 2], 1):
                r = ask(url, ctx, challenge["nonce"], f"evaluator-{n}")
                assert r.status_code == 200 and len(r.json()["votes"]) == 1, r.text
                votes += r.json()["votes"]
            if not enough:
                votes.append(votes[0])                       # one evaluator does not count twice
            out = stack.ask_gateway(A, "/consensus/execute", {
                **operation, "votes": votes, "nonce": challenge["nonce"],
                "challenge_id": challenge["challenge_id"], "idempotency_key": ctx["correlation_id"]}).json()
            assert out["status"] == ("EXECUTED" if enough else "BLOCKED"), out
        r = ask(urls[1], context(), "n", "evaluator-1")
        assert r.status_code == 401 and r.json()["detail"] == "AGENT_SIGNATURE_WRONG_AUDIENCE"
    finally:
        for server in servers:
            server.stop()


def test_the_quorum_can_use_the_agents_question_once_and_for_nothing_else(stack):
    body = vote(A, context("c-once"))
    assert len(stack.ask_quorum(body).json()["votes"]) == 3
    asked = body["evaluate_request"]
    headers = {"content-type": "application/json", SIGNATURE_HEADER: asked["signature"]}

    def as_the_quorum(path, content):
        r = httpx.post(stack.gateway + path, content=content, headers=headers, timeout=15)
        return r.status_code, r.json()["detail"]
    assert as_the_quorum("/evaluate", asked["body"].encode()) == (401, "AGENT_SIGNATURE_REPLAYED")
    assert as_the_quorum("/consensus/challenge", asked["body"].encode()) == (
        401, "AGENT_SIGNATURE_WRONG_REQUEST")
    # Nor does a fresh request to the quorum that carries the used question.
    r = stack.ask_quorum(body)
    assert r.status_code == 403 and "AGENT_SIGNATURE_REPLAYED" in r.json()["detail"]


def test_a_request_to_the_quorum_is_not_one_to_the_gateway(stack):
    raw = question(A, context())
    r = httpx.post(stack.gateway + "/evaluate", timeout=15, **signed(A, QUORUM, "/evaluate", raw))
    assert r.status_code == 401 and r.json()["detail"] == "AGENT_SIGNATURE_WRONG_AUDIENCE"
    r = stack.ask_quorum(vote(A, context(), audience=QUORUM))
    assert r.status_code == 403 and "AGENT_SIGNATURE_WRONG_AUDIENCE" in r.json()["detail"]


def test_the_gateway_checks_who_signed_the_question(stack):
    """B's own signature under a question asked in A's name, carried by A."""
    r = stack.ask_quorum(vote(A, context(), signed_by=B))
    assert r.status_code == 403 and "AGENT_PRINCIPAL_MISMATCH" in r.json()["detail"]


def test_denied_and_escalated_operations_get_no_votes(stack):
    r = stack.ask_quorum(vote(A, context(channel="pager")))
    assert (r.status_code, r.json()["verdict"], r.json()["votes"]) == (200, "DENY", [])
    r = stack.ask_quorum(vote(B, context()), agent=B)
    assert (r.status_code, r.json()["verdict"], r.json()["votes"]) == (200, "ESCALATE", [])


# ---- the quorum's own checks, in front of a gateway that would allow anything ----

@pytest.fixture()
def alone(tmp_path):
    from fastapi.testclient import TestClient

    from tests._notify_harness import _agent_registry_config
    asked = []

    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, json={"policy_hash": "sha256:stub"})
        asked.append(request)
        return httpx.Response(200, json={
            "decision": "ALLOW", "forward_context": json.loads(request.content)["context"]})
    registry = tmp_path / "agents.json"
    registry.write_text(json.dumps(_agent_registry_config(signers=KEYS.items())))
    app = build_quorum_app([SigningKey.generate("e0")], QuorumSettings({
        "MCC_QUORUM_GATEWAY_URL": "http://gw.stub", "MCC_GATEWAY_TENANT_ID": TENANT_ID,
        "MCC_AGENT_SIGNATURE_AUDIENCE": QUORUM, "MCC_AGENT_CREDENTIALS_CONFIG": str(registry)}),
        client=httpx.Client(transport=httpx.MockTransport(handler)))
    client = TestClient(app)

    def send(body, agent=A):
        return client.post("/vote", **signed(agent, QUORUM, "/vote", body))
    send.asked, send.app, send.client = asked, app, client
    return send


def test_the_question_reaches_the_gateway_as_the_agent_signed_it(alone):
    # Spacing, order and number forms that Python would not write itself.
    raw = ('{ "context": {"n": 1.0e2}, "action":"send_notification", "resource_id":"crm",'
           '"actor_id":"%s","identity":"%s" }' % (A, A))
    body = vote(A, {"n": 100.0}, asked=raw)
    r = alone(body)
    assert r.status_code == 200 and len(r.json()["votes"]) == 1, r.text
    (request,) = alone.asked
    assert request.content == raw.encode()
    assert request.headers[SIGNATURE_HEADER] == body["evaluate_request"]["signature"]
    assert "x-api-key" not in request.headers


OTHER = context("other")
REPEATED = json.dumps(question(A, context())).replace(
    '"action": "send_notification"', '"action": "read_status", "action": "send_notification"')


@pytest.mark.parametrize("asked", [
    question(A, OTHER), {**question(A, context()), "action": "read_status"},
    {**question(A, context()), "resource_id": "other"}, question(B, context()),
    {**question(A, context()), "actor_id": B}, {**question(A, context()), "transaction_id": "t"},
    {k: v for k, v in question(A, context()).items() if k != "actor_id"},
    REPEATED, REPEATED.replace('"priority": 2', '"priority": NaN'),
    json.dumps(question(A, context())).replace('"priority": 2', '"priority": true'),
    "", "[]", "[" * 100_000,
], ids=["context", "action", "resource", "actor", "actor_id", "extra", "missing", "repeated-key",
        "nan", "true-for-number", "empty", "array", "deep"])
def test_no_vote_unless_the_question_is_exactly_the_operation(alone, asked):
    body = vote(A, context())
    raw = asked if isinstance(asked, str) else json.dumps(asked)
    proof = signer(A, GATEWAY).headers("POST", "/evaluate", raw.encode())[SIGNATURE_HEADER]
    r = alone({**body, "evaluate_request": {"body": raw, "signature": proof}})
    assert r.status_code == 403 and "EVALUATE_REQUEST_MISMATCH" in r.json()["detail"], r.text
    assert alone.asked == []


def test_a_signing_agent_has_to_bring_the_question(alone):
    body = vote(A, context())
    del body["evaluate_request"]
    r = alone(body)
    assert r.status_code == 422 and "EVALUATE_REQUEST_REQUIRED" in r.json()["detail"]
    r = alone({**body, "evaluate_request": {"body": "{}", "signature": "a\r\nx-api-key: b"}})
    assert r.status_code == 422
    assert alone.asked == []


def test_no_vote_in_another_agents_name_and_none_for_a_copied_request(alone):
    r = alone(vote(A, context()), agent=B)
    assert r.status_code == 403 and "AGENT_PRINCIPAL_MISMATCH" in r.json()["detail"]
    assert alone.asked == []
    request = signed(A, QUORUM, "/vote", vote(A, context()))
    assert alone.client.post("/vote", **request).status_code == 200
    r = alone.client.post("/vote", **request)
    assert r.status_code == 401 and r.json()["detail"] == "AGENT_SIGNATURE_REPLAYED"
    assert len(alone.asked) == 1


def test_no_credential_gets_no_vote(alone):
    assert alone.client.post("/vote", json=vote(A, context())).status_code == 401
    assert alone.asked == []


def test_the_quorum_asks_the_revocation_list(alone):
    asyncio.run(alone.app.state.mcc_agent_revocations.revoke(KEYS[A].kid))
    r = alone(vote(A, context()))
    assert r.status_code == 403 and r.json()["detail"] == "AGENT_CREDENTIAL_REVOKED"
    assert alone.asked == []
    assert alone(vote(B, context()), agent=B).status_code == 200
