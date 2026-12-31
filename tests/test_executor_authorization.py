"""An executor performs a side effect only for a token it verified itself.

Before this change ``{"decision": "ALLOW", "action": "http.request"}``, with no
signature, made the egress executor send the request.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from egress_proxy.app import EgressService
from egress_proxy.canonical_action import build_canonical_action
from egress_proxy.config import EgressSettings
from egress_proxy.executor import HTTPEgressExecutor
from egress_proxy.models import HTTPExecuteRequest
from egress_proxy.runtime import EgressRuntime
from mcc_core import SigningKey
from mcc_core.execution_authorization import UnauthorizedExecution
from pilot.outbound_executor import OutboundHTTPExecutor
from tests._egress_auth import engine, verifier

run = asyncio.run
HOST = "93.184.216.34"
ACTION = "http.request"
BODY = {"amount": 100}


def _payload(amount=100):
    return build_canonical_action(method="POST", url=f"https://{HOST}/charge", headers={},
                                  body={"amount": amount})


class Sent(Exception):
    """The executor got past its authorization check."""


@pytest.fixture(params=["egress", "outbound"])
def case(request, monkeypatch):
    """(executor, engine, payload) with the network replaced by a counter."""
    eng, sent = engine(), []
    if request.param == "egress":
        ex, payload = HTTPEgressExecutor(), _payload()

        async def send(method, url, headers, body, **_kw):
            sent.append(body)
            return dict(host=HOST, port=443, pinned_ip=HOST, peer_ip=HOST, status=200,
                        tls_validated=True, redirect_chain=[], final_url=url, headers={},
                        body="", truncated=False)
        monkeypatch.setattr(ex, "_run_with_redirects", send)
    else:
        ex, payload = OutboundHTTPExecutor("http://127.0.0.1:1"), dict(BODY)

        class Client:
            def __init__(self, **_kw): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *_a): return False

            async def post(self, url, *, json, headers):
                sent.append(json)
                return type("R", (), {"status_code": 200, "json": staticmethod(dict), "text": ""})()
        monkeypatch.setattr("pilot.outbound_executor.httpx.AsyncClient", Client)
    ex.sent = sent
    return ex, eng, payload


def _token(eng, payload, **kw):
    return eng.issue_token(**{**dict(verdict="ALLOW", subject="agent/a", action=ACTION,
                                     payload=payload), **kw})


def _refused(ex, token, payload, reason, action=ACTION):
    with pytest.raises(UnauthorizedExecution, match=reason):
        run(ex.execute(action, payload, authorization=token))
    assert ex.sent == [] and ex.count() == 0


def test_a_signed_token_for_this_operation_executes_once(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    token = _token(eng, payload)
    run(ex.execute(ACTION, payload, authorization=token))
    assert len(ex.sent) == 1
    with pytest.raises(UnauthorizedExecution, match="TOKEN_ALREADY_USED"):
        run(ex.execute(ACTION, payload, authorization=token))
    assert len(ex.sent) == 1


@pytest.mark.parametrize("token", [
    None, {}, "ALLOW", [], {"decision": "ALLOW", "action": ACTION},
    {"decision": "ALLOW", "action": ACTION, "kid": "egress-test", "sig": "AAAA"},
    {"decision": "ALLOW", "action": ACTION, "kid": ["egress-test"]},
], ids=["none", "empty", "string", "list", "unsigned", "bad-signature", "unhashable-kid"])
def test_an_unsigned_or_malformed_token_is_refused(case, token):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    _refused(ex, token, payload, "refused")


def test_an_executor_without_trusted_keys_refuses_even_a_genuine_token(case):
    ex, eng, payload = case
    _refused(ex, _token(eng, payload), payload, "NO_VERIFIER")


def test_a_token_from_another_signer_is_refused(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    same_kid = engine(SigningKey.generate(eng.signing_key.kid))
    other_kid = engine(SigningKey.generate("other"))
    _refused(ex, _token(same_kid, payload), payload, "INVALID_SIGNATURE")
    _refused(ex, _token(other_kid, payload), payload, "UNTRUSTED_KEY")


@pytest.mark.parametrize("claim,value", [
    ("decision", "CONSTRAIN"), ("action", "other"), ("exp", 2**40), ("jti", "fresh"),
    ("payload_hash", "sha256:" + "1" * 64)])
def test_a_changed_claim_breaks_the_signature(case, claim, value):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    _refused(ex, {**_token(eng, payload), claim: value}, payload, "INVALID_SIGNATURE")


def test_a_genuine_token_does_not_cover_another_action_or_payload(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    token = _token(eng, payload)
    changed = {**payload, ("body.amount" if "body.amount" in payload else "amount"): 1_000_000}
    _refused(ex, token, changed, "PAYLOAD_HASH_MISMATCH")
    _refused(ex, token, payload, "ACTION_HASH_MISMATCH", action="delete")
    run(ex.execute(ACTION, payload, authorization=token))      # refusals did not use it up
    assert len(ex.sent) == 1


def test_expired_early_and_foreign_tokens_are_refused(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    now = int(time.time())
    _refused(ex, _token(eng, payload, now=now - 120), payload, "TOKEN_NOT_CURRENT")
    _refused(ex, _token(eng, payload, now=now + 600), payload, "TOKEN_NOT_CURRENT")
    key = eng.signing_key
    _refused(ex, _token(engine(key, audience="other"), payload), payload, "AUDIENCE_MISMATCH")
    _refused(ex, _token(engine(key, policy_hash="sha256:" + "f" * 64), payload), payload,
             "POLICY_HASH_MISMATCH")


def test_a_signed_non_executable_verdict_is_refused(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    claims = {k: v for k, v in _token(eng, payload).items() if k not in ("sig", "signature", "kid")}
    for verdict in ("DENY", "ESCALATE"):
        _refused(ex, eng.signing_key.sign_token({**claims, "decision": verdict}), payload,
                 "NON_EXECUTABLE_VERDICT")


def test_concurrent_use_of_one_token_executes_once(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    token = _token(eng, payload)

    async def go():
        return await asyncio.gather(*(ex.execute(ACTION, payload, authorization=token)
                                      for _ in range(20)), return_exceptions=True)

    results = run(go())
    assert len(ex.sent) == 1
    assert sum(isinstance(r, UnauthorizedExecution) for r in results) == 19


def test_the_trusted_keys_cannot_be_replaced(case):
    ex, eng, payload = case
    ex.bind_authorization(verifier(eng))
    attacker = engine(SigningKey.generate("attacker"))
    with pytest.raises(RuntimeError, match="already bound"):
        ex.bind_authorization(verifier(attacker))
    _refused(ex, _token(attacker, payload), payload, "UNTRUSTED_KEY")


# ---- the real proxy ----

def _proxy(tmp_path):
    svc = EgressService(EgressRuntime(EgressSettings(
        mcc_env="dev", api_key="agent-key", operator_api_key="op-key", allowed_hosts=HOST,
        allowed_methods="post", max_amount=5000, audit_log_path=str(tmp_path / "a.jsonl")), env={}))
    sent = svc.sent = []

    async def send(method, url, headers, body, **_kw):
        sent.append(body)
        return dict(host=HOST, port=443, pinned_ip=HOST, peer_ip=HOST, status=200,
                    tls_validated=True, redirect_chain=[], final_url=url, headers={},
                    body="", truncated=False)
    svc.rt.executor._run_with_redirects = send
    return svc


def test_the_proxy_executes_through_a_verified_token_and_not_around_it(tmp_path):
    svc = _proxy(tmp_path)

    async def go():
        with pytest.raises(UnauthorizedExecution):
            await svc.rt.executor.execute(ACTION, _payload(),
                                          authorization={"decision": "ALLOW", "action": ACTION})
        assert svc.sent == []
        return await svc.handle(HTTPExecuteRequest(
            method="POST", url=f"https://{HOST}/charge", body=BODY, actor="agent/egress",
            resource="acct-1", transaction_id="t", idempotency_key="i"))

    resp, _status = run(go())
    assert resp.executed and len(svc.sent) == 1
