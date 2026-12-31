"""The destination is part of the decision: host, port, path, query and method.

The first MVP interceptor (``interceptors/egress_proxy.py``, removed) governed
only an action name and the JSON body. Three requests therefore passed with the
mandate for an ordinary payment: the same body to another host, an amount moved
into the query string, and a GET with a side effect. These tests run them
against ``egress_proxy``.
"""
from __future__ import annotations

import asyncio

import pytest

from egress_proxy.canonical_action import action_hash, build_canonical_action
from egress_proxy.config import EgressSettings
from egress_proxy.runtime import build_egress_authority
from mcc_core import DecisionEngine, ExecutionGate, InMemoryNonceRegistry, SigningKey, Verdict

HOLDER = "agent/egress"
PAY = "https://pay.example/charge"
POLICY_HASH = "sha256:" + "0" * 64


def _verdict(*, allowed_hosts: str = "pay.example", **request) -> Verdict:
    settings = EgressSettings(
        mcc_env="dev", api_key="agent-key", operator_api_key="op-key",
        allowed_hosts=allowed_hosts, allowed_methods="get,post", max_amount=5000)
    return build_egress_authority(settings).evaluate(
        identity=HOLDER, action="http.request",
        context=build_canonical_action(**request)).verdict


def test_control_the_ordinary_payment_is_allowed():
    assert _verdict(method="POST", url=PAY, body={"amount": 100}) == Verdict.ALLOW


@pytest.mark.parametrize("request_", [
    dict(method="POST", url="https://evil.example/charge", body={"amount": 100}),
    dict(method="POST", url="https://pay.example.evil.example/charge", body={"amount": 100}),
    dict(method="POST", url=f"{PAY}?amount=1000000"),
    dict(method="GET", url="https://pay.example/execute?amount=1000000"),
    dict(method="DELETE", url=PAY, body={"amount": 100}),
], ids=["other-host", "lookalike-host", "amount-only-in-query", "get-side-effect", "delete"])
def test_attacks_that_passed_the_removed_interceptor_are_denied(request_):
    assert _verdict(**request_) == Verdict.DENY


def test_no_allowed_hosts_denies_every_host():
    assert _verdict(allowed_hosts="", method="POST", url=PAY, body={"amount": 100}) == Verdict.DENY


@pytest.mark.parametrize("changed", [
    dict(url="https://evil.example/charge"),
    dict(url="https://pay.example:8443/charge"),
    dict(url="http://pay.example/charge"),
    dict(url="https://pay.example/refund"),
    dict(url=f"{PAY}?amount=1000000"),
    dict(method="GET"),
    dict(body={"amount": 101}),
], ids=["host", "port", "scheme", "path", "query", "method", "body"])
def test_a_token_authorizes_only_the_destination_it_was_signed_for(changed):
    base = dict(method="POST", url=PAY, body={"amount": 100})
    signed, other = build_canonical_action(**base), build_canonical_action(**{**base, **changed})
    assert action_hash(signed) != action_hash(other)

    key = SigningKey.generate("egress-test")
    engine = DecisionEngine(signing_key=key, issuer="mcc/core", audience="egress",
                            policy_id="egress/v1", policy_hash=POLICY_HASH)
    gate = ExecutionGate(trusted_keys={key.kid: key.public_key()}, audience="egress",
                         nonce_registry=InMemoryNonceRegistry(), policy_hash=POLICY_HASH)

    def verify(payload):
        token = engine.issue_token(verdict="ALLOW", subject=HOLDER, action="http.request",
                                   payload=signed)
        return asyncio.run(gate.verify(token, action="http.request", payload=payload))

    assert verify(signed).allowed
    refused = verify(other)
    assert not refused.allowed and "PAYLOAD" in refused.reason.upper()
