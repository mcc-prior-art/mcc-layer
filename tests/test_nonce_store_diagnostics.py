"""One-time-id store: an outage is reported as an outage, and the in-memory
store does not slow down as it fills.

Before this change (reproduced by the non-vacuity tests):
  * a signed agent or operator request arriving while Redis was down was
    refused as ``401 AGENT_SIGNATURE_REPLAYED`` -- an outage read as an attack;
  * ``InMemoryNonceRegistry.consume`` scanned every live entry on each call,
    so throughput fell from ~10k to ~500 ops/s between 10k and 100k entries.
Neither was a bypass: both refused. The fixes keep every refusal.
"""

import asyncio
import time

import pytest

from mcc_core import InMemoryNonceRegistry, NonceStoreUnavailable, RedisNonceRegistry
from tests.ha._redis_lab import REDIS_AVAILABLE, RealRedisServer
from tests.test_agent_signature import App, signature

run = asyncio.run


class _Client:
    def __init__(self, reply=None, exc=None):
        self.reply, self.exc = reply, exc

    async def set(self, *a, **kw):
        if self.exc:
            raise self.exc
        return self.reply


# ---- RedisNonceRegistry ---------------------------------------------------

@pytest.mark.parametrize("client", [_Client(exc=ConnectionError("down")), _Client(exc=TimeoutError()),
                                    _Client(reply="OK?"), _Client(reply=1)])
def test_store_failure_raises_in_strict_call_and_stays_false_in_consume(client):
    reg = RedisNonceRegistry(client)
    with pytest.raises(NonceStoreUnavailable):
        run(reg.consume_or_raise("n-1", 60))
    assert run(reg.consume("n-1", 60)) is False        # the gate's contract is unchanged


def test_first_use_and_replay_answers():
    assert run(RedisNonceRegistry(_Client(reply=True)).consume_or_raise("n", 60)) is True
    assert run(RedisNonceRegistry(_Client(reply=None)).consume_or_raise("n", 60)) is False
    # invalid input is a refusal, not an outage
    assert run(RedisNonceRegistry(_Client(reply=True)).consume_or_raise("", 60)) is False


@pytest.mark.skipif(not REDIS_AVAILABLE, reason="redis-server binary not found on PATH")
def test_signed_request_during_real_redis_outage_is_503_not_replay():
    server = RealRedisServer().start()
    try:
        async def go():
            reg = RedisNonceRegistry.from_url(server.url, op_timeout_seconds=1.0)
            app = App(nonces=reg)
            first = await app.asend(signature(jti="a" * 24))
            replay = await app.asend(signature(jti="a" * 24))
            server.kill()
            outage = await app.asend(signature(jti="b" * 24))
            return first, replay, outage, len(app.calls)
        first, replay, outage, calls = run(go())
    finally:
        server.stop()
    assert first == (200, None)
    assert replay == (401, "AGENT_SIGNATURE_REPLAYED")
    assert outage == (503, "AGENT_SIGNATURE_STORE_UNAVAILABLE")
    assert calls == 1                                    # nothing reached the app during the outage


def test_operator_signature_uses_the_same_status_mapping():
    from mcc_core.agent_signature import refusal_status
    assert refusal_status("AGENT_SIGNATURE_STORE_UNAVAILABLE") == 503
    assert refusal_status("AGENT_SIGNATURE_REPLAYED") == 401
    assert refusal_status("AGENT_CREDENTIAL_REVOKED") == 403
    import inspect

    import mcc_core.operator_signature as op
    assert "refusal_status(resolution.error)" in inspect.getsource(op)


def test_a_registry_without_strict_call_still_refuses():
    class Legacy:
        async def consume(self, nonce, ttl_seconds=0):
            return False
    assert App(nonces=Legacy()).send(signature()) == (401, "AGENT_SIGNATURE_REPLAYED")


# ---- InMemoryNonceRegistry ------------------------------------------------

def test_in_memory_replay_expiry_and_reuse():
    reg = InMemoryNonceRegistry()
    assert run(reg.consume("x", 0.05)) is True
    assert run(reg.consume("x", 0.05)) is False
    time.sleep(0.08)
    assert run(reg.consume("x", 60)) is True             # expired, may be used again
    assert run(reg.consume("x", 60)) is False
    # the old heap entry for "x" must not remove the new one
    time.sleep(0.01)
    assert run(reg.consume("y", 60)) is True
    assert run(reg.consume("x", 60)) is False
    assert run(reg.consume("", 60)) is False


def test_in_memory_expired_entries_are_dropped():
    reg = InMemoryNonceRegistry()
    for i in range(1000):
        run(reg.consume(f"e{i}", 0.01))
    time.sleep(0.03)
    run(reg.consume("trigger", 60))
    assert len(reg._seen) == 1 and len(reg._expiry) == 1


def test_in_memory_consume_does_not_slow_down_as_it_fills():
    """Before: ~5% of the starting speed at 100k live entries. After: flat.
    Medians of the first and last three blocks (a GC pause can hit one block);
    the 25% bound leaves room for a noisy CI machine."""
    reg = InMemoryNonceRegistry()

    async def block(tag):
        t = time.perf_counter()
        for i in range(10000):
            await reg.consume(f"{tag}-{i}", 600)
        return time.perf_counter() - t
    times = [run(block(b)) for b in range(10)]
    assert len(reg._seen) == 100000
    import statistics
    assert statistics.median(times[:3]) / statistics.median(times[-3:]) > 0.25, times
