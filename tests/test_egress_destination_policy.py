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
from egress_proxy.observability import ErrorCode, classify_reason
from egress_proxy.runtime import _policy_hash, build_egress_authority
from mcc_core import DecisionEngine, ExecutionGate, InMemoryNonceRegistry, SigningKey, Verdict

HOLDER = "agent/egress"
PAY = "https://pay.example/charge"
POLICY_HASH = "sha256:" + "0" * 64


def _settings(**over) -> EgressSettings:
    return EgressSettings(**{**dict(
        mcc_env="dev", api_key="agent-key", operator_api_key="op-key",
        allowed_hosts="pay.example", allowed_methods="get,post", max_amount=5000), **over})


def _decide(*, identity: str = HOLDER, settings: dict = {}, **request):
    return build_egress_authority(_settings(**settings)).evaluate(
        identity=identity, action="http.request", context=build_canonical_action(**request))


def _verdict(*, allowed_hosts: str = "pay.example", **request) -> Verdict:
    return _decide(settings={"allowed_hosts": allowed_hosts}, **request).verdict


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


# --- query parameters: denied unless their name is listed ---

BODY = {"amount": 1}


@pytest.mark.parametrize("identity", [HOLDER, "agent/no-mandate"])
@pytest.mark.parametrize("query", [
    "amount=1000000", "note=ok&amount=1000000", "Note=x", "NOTE=x", "note%20=x", "note[]=x",
    "%6Eote2=x", "amount", "=x", "note=1&note2=2",
])
def test_unlisted_query_parameter_is_denied_for_every_identity(identity, query):
    d = _decide(identity=identity, settings={"allowed_query_params": "note"},
                method="POST", url=f"{PAY}?{query}", body=BODY)
    assert d.verdict == Verdict.DENY and d.reason.startswith("QUERY_NOT_ALLOWED")
    assert classify_reason(d.reason) == ErrorCode.QUERY_NOT_ALLOWED


def test_no_query_parameter_is_allowed_by_default():
    assert _decide(method="POST", url=f"{PAY}?note=x", body=BODY).verdict == Verdict.DENY
    assert _decide(method="POST", url=PAY, body=BODY).verdict == Verdict.ALLOW


@pytest.mark.parametrize("query", ["note=x", "note=1&note=2", "note=", "pageSize=5&note=x"])
def test_listed_query_parameters_are_allowed(query):
    assert _decide(settings={"allowed_query_params": " note , pageSize "},
                   method="POST", url=f"{PAY}?{query}", body=BODY).verdict == Verdict.ALLOW


def test_listed_parameters_leave_the_other_verdicts_unchanged():
    listed = {"allowed_query_params": "note"}
    url = f"{PAY}?note=x"
    assert _decide(settings=listed, method="POST", url=url,
                   body={"amount": 9000}).verdict == Verdict.CONSTRAIN
    assert _decide(settings=listed, identity="agent/no-mandate", method="POST", url=url,
                   body=BODY).verdict == Verdict.ESCALATE


@pytest.mark.parametrize("query", ["note=x", 7, [["note"]], [None], [[["note"], "x"]], {"note": "1"}])
def test_malformed_query_in_the_action_is_denied(query):
    action = build_canonical_action(method="POST", url=PAY, body=BODY)
    action["query"] = query
    d = build_egress_authority(_settings(allowed_query_params="note")).evaluate(
        identity=HOLDER, action="http.request", context=action)
    assert d.verdict == Verdict.DENY


def test_the_list_is_part_of_the_policy_hash():
    assert _policy_hash(_settings()) != _policy_hash(_settings(allowed_query_params="note"))
    assert (_policy_hash(_settings(allowed_query_params="a,b"))
            == _policy_hash(_settings(allowed_query_params="b, a")))


# --- URL paths ---

PATHS = {"allowed_paths": "/charge, /campaigns/*/budget"}


def _at(path, *, settings=PATHS, identity=HOLDER, body=BODY):
    return _decide(identity=identity, settings=settings, method="POST",
                   url=f"https://pay.example{path}", body=body)


@pytest.mark.parametrize("path", ["/charge", "/campaigns/camp-42/budget", "/campaigns/a.b/budget"])
def test_listed_paths_are_allowed(path):
    assert _at(path).verdict == Verdict.ALLOW


@pytest.mark.parametrize("identity", [HOLDER, "agent/no-mandate"])
@pytest.mark.parametrize("path", [
    "/refund", "/", "", "/Charge", "/charge/", "/charge/x", "//charge", "/charge//", "/x/charge",
    "/charge;v=1", "/charge%2F..%2Frefund", "/%63harge", "/charge/../refund", "/campaigns/budget",
    "/campaigns//budget", "/campaigns/../budget", "/campaigns/./budget", "/campaigns/%2e%2e/budget",
    "/campaigns/a%2Fb/budget", "/campaigns/a;b/budget", "/campaigns/a/b/budget",
    "/campaigns/*/budget/../../admin", "/campaigns/a\\b/budget",
])
def test_unlisted_paths_are_denied_for_every_identity(identity, path):
    d = _at(path, identity=identity)
    assert d.verdict == Verdict.DENY and classify_reason(d.reason) == ErrorCode.PATH_NOT_ALLOWED


@pytest.mark.parametrize("pattern", [
    "charge", "/a/../b", "/./a", "/a*", "/a/**", "/a?x=1", "/a#x", "/a\\b", "*"])
def test_an_unsupported_path_pattern_refuses_to_load(pattern):
    with pytest.raises(ValueError, match="MCC_EGRESS_ALLOWED_PATHS"):
        build_egress_authority(_settings(allowed_paths=pattern))


# --- JSON body fields ---

FIELDS = {"allowed_body_fields": "amount,currency"}


def _with_body(body, *, settings=FIELDS, identity=HOLDER):
    return _decide(identity=identity, settings=settings, method="POST", url=PAY, body=body)


def test_listed_body_fields_are_allowed_and_still_bounded():
    assert _with_body({"amount": 1}).verdict == Verdict.ALLOW
    assert _with_body({"amount": 1, "currency": "EUR"}).verdict == Verdict.ALLOW
    d = _with_body({"amount": 9000, "currency": "EUR"})
    assert d.verdict == Verdict.CONSTRAIN and d.forward_context["body.amount"] == 5000


@pytest.mark.parametrize("identity", [HOLDER, "agent/no-mandate"])
@pytest.mark.parametrize("body", [
    {"amount": 1, "total": 1_000_000}, {"amount": 1, "Amount": 1_000_000},
    {"amount": 1, "amount ": 2}, {"amount": 1, "": 2}, {"amount": 1, "body.amount": 2},
    "amount=1000000", '{"amount": 1000000}',
], ids=["other-field", "case", "padded", "empty-name", "prefixed", "form", "raw-json"])
def test_unlisted_body_content_is_denied_for_every_identity(identity, body):
    d = _with_body(body, identity=identity)
    assert d.verdict == Verdict.DENY and classify_reason(d.reason) == ErrorCode.BODY_NOT_ALLOWED


def test_not_set_is_unrestricted_and_set_but_empty_allows_nothing():
    no_cap = {"max_amount": None}
    any_request = dict(method="POST", url="https://pay.example/anything", body={"x": 1})
    assert _decide(settings=no_cap, **any_request).verdict == Verdict.ALLOW
    assert _decide(settings={**no_cap, "allowed_paths": ""}, **any_request).verdict == Verdict.DENY
    assert _decide(settings={**no_cap, "allowed_body_fields": ""},
                   **any_request).verdict == Verdict.DENY
    assert _decide(settings={**no_cap, "allowed_body_fields": ""}, method="GET",
                   url=PAY).verdict == Verdict.ALLOW


def test_path_and_body_lists_are_part_of_the_policy_hash():
    hashes = {_policy_hash(_settings(**s)) for s in (
        {}, {"allowed_paths": ""}, {"allowed_paths": "/a"},
        {"allowed_body_fields": ""}, {"allowed_body_fields": "a"})}
    assert len(hashes) == 5
