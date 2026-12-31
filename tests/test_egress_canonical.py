"""Canonical HTTP action binding: deterministic, equivalence-stable, tamper-sensitive."""

from urllib.parse import parse_qsl, urlsplit

import pytest

from egress_proxy.canonical_action import (
    CanonicalActionError,
    action_hash,
    build_canonical_action,
    reconstruct_request,
)


def _h(**kw):
    return action_hash(build_canonical_action(**kw))


def test_method_and_query_and_header_order_normalized():
    a = build_canonical_action(method="post", url="http://Up:8/p?b=2&a=1",
                               headers={"Content-Type": "application/json", "Accept": "x"})
    assert a["method"] == "POST" and a["host"] == "up" and a["port"] == 8
    assert a["query"] == [["a", "1"], ["b", "2"]]
    assert a["headers"] == [["accept", "x"], ["content-type", "application/json"]]


def test_equivalent_actions_same_hash():
    h1 = _h(method="POST", url="http://up:8/p?a=1&b=2",
            headers={"content-type": "application/json"}, body={"x": 1, "y": 2})
    h2 = _h(method="post", url="http://up:8/p?b=2&a=1",
            headers={"content-type": "application/json"}, body={"y": 2, "x": 1})
    assert h1 == h2


@pytest.mark.parametrize("a,b", [
    (dict(method="POST", url="http://up/p"), dict(method="PUT", url="http://up/p")),
    (dict(method="GET", url="http://up/p"), dict(method="GET", url="http://up2/p")),
    (dict(method="GET", url="http://up/p"), dict(method="GET", url="http://up/q")),
    (dict(method="GET", url="http://up/p?a=1"), dict(method="GET", url="http://up/p?a=2")),
    (dict(method="GET", url="http://up:8/p"), dict(method="GET", url="http://up:9/p")),
    (dict(method="POST", url="http://up/p", body={"amount": 1}),
     dict(method="POST", url="http://up/p", body={"amount": 2})),
    (dict(method="POST", url="http://up/p", headers={"content-type": "a"}),
     dict(method="POST", url="http://up/p", headers={"content-type": "b"})),
])
def test_material_difference_changes_hash(a, b):
    assert _h(**a) != _h(**b)


def test_ungoverned_and_hopbyhop_headers_dropped():
    a = build_canonical_action(method="GET", url="http://up/p",
                               headers={"X-Secret": "s", "Connection": "keep-alive",
                                        "Host": "evil", "content-type": "j"})
    names = [h[0] for h in a["headers"]]
    assert names == ["content-type"]  # x-secret, connection, host all dropped


def test_reconstruct_roundtrip_json():
    a = build_canonical_action(method="POST", url="http://up:8/charge?a=1",
                               headers={"content-type": "application/json"},
                               body={"amount": 10, "currency": "USD"})
    method, url, headers, body = reconstruct_request(a)
    assert method == "POST" and url == "http://up:8/charge?a=1"
    assert headers == {"content-type": "application/json"}
    assert body == {"amount": 10, "currency": "USD"}


# The canonical query stores decoded pairs. Joining them without encoding turned
# ONE signed parameter into several, or cut the query short.
@pytest.mark.parametrize("query,signed", [
    ("note=1%26amount%3D1000000", [["note", "1&amount=1000000"]]),
    ("a%26b=1", [["a&b", "1"]]),
    ("a%3Db=1", [["a=b", "1"]]),
    ("a=x%23frag&b=2", [["a", "x#frag"], ["b", "2"]]),
    ("a=1%2B1", [["a", "1+1"]]),
    ("a=100%2525", [["a", "100%25"]]),
    ("a=%0d%0aX-Injected:1", [["a", "\r\nX-Injected:1"]]),
    ("a=b+c", [["a", "b c"]]),
    ("a=%C3%A9", [["a", "\u00e9"]]),
    ("a=&b", [["a", ""], ["b", ""]]),
    ("a=2&a=1", [["a", "1"], ["a", "2"]]),
])
def test_rebuilt_url_carries_exactly_the_signed_query(query, signed):
    a = build_canonical_action(method="GET", url=f"https://up/p?{query}")
    assert a["query"] == signed
    url = reconstruct_request(a)[1]
    sent = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    assert [list(p) for p in sent] == signed
    assert urlsplit(url).fragment == ""
    assert action_hash(build_canonical_action(method="GET", url=url)) == action_hash(a)


@pytest.mark.parametrize("field,value", [
    ("path", "/p?amount=1000000"), ("path", "/p#x"), ("host", "up/evil"),
    ("host", "user@up"), ("scheme", "ftp"),
])
def test_action_that_cannot_be_rebuilt_exactly_is_refused(field, value):
    a = build_canonical_action(method="GET", url="https://up/p?a=1")
    a[field] = value
    with pytest.raises(CanonicalActionError):
        reconstruct_request(a)


def test_clamped_json_action_recanonicalizes_identically():
    # The core CONSTRAIN invariant: clamping body.amount yields an action equal to
    # re-canonicalizing the clamped request (no stale body hash).
    original = build_canonical_action(method="POST", url="http://up/c", body={"amount": 10000})
    clamped = dict(original)
    clamped["body.amount"] = 5000
    rebuilt = build_canonical_action(method="POST", url="http://up/c", body={"amount": 5000})
    assert clamped == rebuilt and action_hash(clamped) == action_hash(rebuilt)
    assert action_hash(clamped) != action_hash(original)


@pytest.mark.parametrize("url", [
    "ftp://up/p", "http://user:pass@up/p", "http://up:99999/p", "://nohost", "notaurl",
])
def test_invalid_urls_rejected(url):
    with pytest.raises(CanonicalActionError):
        build_canonical_action(method="GET", url=url)


def test_unsupported_method_rejected():
    with pytest.raises(CanonicalActionError):
        build_canonical_action(method="TRACE", url="http://up/p")


def test_oversized_body_rejected():
    with pytest.raises(CanonicalActionError):
        build_canonical_action(method="POST", url="http://up/p", body={"x": "a" * (2 * 1024 * 1024)})
