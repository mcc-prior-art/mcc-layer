"""The TLS context of outbound calls is read once, and checks exactly what it did.

Before: every governed execution parsed the whole root-certificate bundle again
(about 7.5 ms on the event loop, the largest single cost of an execution).
"""
import asyncio
import os
import shutil
import ssl
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from egress_proxy.executor import HTTPEgressExecutor
from egress_proxy.secure_transport import shared_ssl_context
from gateway.governance_api import _httpx_upstream
from mcc_core import client_tls
from pilot_notify.governed_upstream import UpstreamReceiptError, receipt_verifying_upstream
from tests._tls_harness import (
    make_ca, make_leaf, serve_https, write_ca_bundle, write_cert_and_key,
)
from tests.test_egress_https import AUTH, HOST, _act, _app, _executor

run = asyncio.run


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(client_tls, "_contexts", {})
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)


@pytest.fixture
def loads(monkeypatch):
    """Every time a root bundle is parsed."""
    seen = []
    real = ssl.create_default_context

    def counting(*a, **kw):
        seen.append(kw)
        return real(*a, **kw)
    monkeypatch.setattr(ssl, "create_default_context", counting)
    return seen


def _site(tmp_path, name, hostname="localhost"):
    """An HTTPS service with a CA of its own: (ca_file, port)."""
    d = tmp_path / name
    d.mkdir()
    ca_key, ca = make_ca(name)
    key, cert = make_leaf(ca_key, ca, hostname)
    certfile, keyfile = write_cert_and_key(d, cert, key, prefix="leaf")
    return write_ca_bundle(d, ca), serve_https(_app(), certfile, keyfile)


def _replace(target, source):
    """Swap a CA bundle the way operators do: a new file renamed into place."""
    shutil.copy(source, str(target) + ".new")
    os.replace(str(target) + ".new", target)


# ---------------- the cost is gone ----------------

def test_gateway_upstream_reads_the_roots_once(tmp_path, monkeypatch, loads):
    ca, port = _site(tmp_path, "a")
    monkeypatch.setenv("SSL_CERT_FILE", ca)
    upstream = _httpx_upstream(f"https://localhost:{port}")

    async def many():
        for _ in range(5):
            assert (await upstream("pay", {"n": 1}))["upstream_status"] == 200
    run(many())
    assert len(loads) == 1


def test_egress_reads_the_roots_once(tmp_path, loads):
    ca, port = _site(tmp_path, "a", HOST)
    ex = _executor(ca)
    for _ in range(3):      # a new event loop each time
        assert run(ex.execute("http.request", _act(f"https://{HOST}:{port}/x"),
                              authorization=AUTH))["tls_validated"] is True
    assert len(loads) == 1


def test_concurrent_first_use_builds_one_context(loads):
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda _: client_tls.httpx_client_context(), range(32)))
    assert len({id(c) for c in got}) == 1 and len(loads) == 1


# ---------------- the checks are the same ----------------

def test_shared_contexts_check_certificate_and_host_name():
    plain = httpx.create_ssl_context()
    for ctx in (client_tls.httpx_client_context(), shared_ssl_context()):
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    shared = client_tls.httpx_client_context()
    assert shared.cert_store_stats() == plain.cert_store_stats()
    assert shared.minimum_version == plain.minimum_version
    assert shared.options == plain.options


def test_untrusted_service_and_wrong_host_are_still_refused(tmp_path, monkeypatch):
    ca, good = _site(tmp_path, "good")
    _, untrusted = _site(tmp_path, "untrusted")
    wrong_ca, wrong_host = _site(tmp_path, "wrong", "other.test")
    both = tmp_path / "both.pem"
    both.write_bytes(open(ca, "rb").read() + open(wrong_ca, "rb").read())
    monkeypatch.setenv("SSL_CERT_FILE", str(both))

    async def calls():
        # After a successful handshake on the same shared context.
        await _httpx_upstream(f"https://localhost:{good}")("pay", {})
        for port in (untrusted, wrong_host):
            with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                await _httpx_upstream(f"https://localhost:{port}")("pay", {})
            with pytest.raises(UpstreamReceiptError, match="ConnectError"):
                await receipt_verifying_upstream(f"https://localhost:{port}")("pay", {})
    run(calls())


@pytest.mark.parametrize("surface", ["gateway", "egress"])
def test_replaced_roots_take_effect_on_the_next_request(tmp_path, monkeypatch, surface):
    host = HOST if surface == "egress" else "localhost"
    old_ca, old = _site(tmp_path, "old", host)
    new_ca, new = _site(tmp_path, "new", host)
    roots = tmp_path / "roots.pem"
    _replace(roots, old_ca)
    monkeypatch.setenv("SSL_CERT_FILE", str(roots))

    def reaches(port):
        try:
            if surface == "gateway":
                run(_httpx_upstream(f"https://localhost:{port}")("pay", {}))
            else:
                run(_executor(str(roots)).execute(
                    "http.request", _act(f"https://{HOST}:{port}/x"), authorization=AUTH))
            return True
        except httpx.ConnectError:
            return False

    assert reaches(old) and not reaches(new)
    _replace(roots, new_ca)
    assert reaches(new) and not reaches(old)      # the withdrawn root is no longer trusted


def test_unreadable_roots_refuse_instead_of_reusing_the_old_ones(tmp_path):
    ca, _ = _site(tmp_path, "a", HOST)
    roots = tmp_path / "roots.pem"
    _replace(roots, ca)
    shared_ssl_context(ca_file=str(roots))
    roots.write_text("not a certificate")
    with pytest.raises(ssl.SSLError):
        shared_ssl_context(ca_file=str(roots))
    roots.unlink()
    with pytest.raises(OSError):
        shared_ssl_context(ca_file=str(roots))


# ---------------- a client identity is never shared ----------------

@pytest.mark.parametrize("hop", [
    {"client_cert": b"", "client_key": None},
    {"client_cert": b"", "client_key": b""},
    {"client_cert": b"x", "client_key": None},
])
def test_incomplete_client_identity_is_refused_not_dropped(hop):
    """An empty certificate must not send the request without an identity."""
    from egress_proxy.credentials import CredentialError
    ex = HTTPEgressExecutor()

    class Dest:
        pinned_ip, ips = "127.0.0.1", ["127.0.0.1"]
    with pytest.raises(CredentialError):
        run(ex._send_once("GET", "https://x.test/", {}, None, "https", Dest, hopc=hop))
    assert client_tls._contexts == {}


def test_governed_ca_gets_a_context_of_its_own(tmp_path, monkeypatch):
    """A CA that one credential brings is not trusted for anyone else."""
    import egress_proxy.executor as module
    ca, _ = _site(tmp_path, "governed", HOST)
    used = []

    def capture(**kw):
        used.append(kw["ssl_context"])
        raise RuntimeError("stop before the network")
    monkeypatch.setattr(module, "build_pinned_transport", capture)
    ex = HTTPEgressExecutor()

    class Dest:
        pinned_ip, ips = "127.0.0.1", ["127.0.0.1"]
    for hop in ({"ca_data": open(ca, "rb").read()}, {}):
        with pytest.raises(RuntimeError):
            run(ex._send_once("GET", "https://x.test/", {}, None, "https", Dest, hopc=hop))
    assert used[0] is not used[1]
    assert used[0].cert_store_stats()["x509_ca"] == 1
    assert [held for _, held in client_tls._contexts.values()] == [used[1]]
