"""T-04: every service checks time against the same trusted clock.

Before 2027-01-01 (reproduced in the non-vacuity controls below):

* the egress proxy and ``main.py`` ignored ``MCC_TIME_TRUST_BACKEND``: their
  gate, approvals, challenges, coordinator and token issuance always used the
  process's own clock, so a Redis-time deployment was only Redis-time on the
  gateway;
* enforcement mode accepted ``MCC_TIME_TRUST_BACKEND=local``;
* ``RedisTimeSource`` held one async client. Services sample the clock once in
  a throwaway startup loop (the audit-integrity startup pass); every later
  sample then failed with "Event loop is closed", so a gateway in enforcement
  with the Redis clock refused every time-checked operation after startup.

Redis TIME is a shared, validated reference (skew, round trip, rollback), not
authenticated UTC; see docs/security and docs/TRUSTED_TIME.md.
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcc_core.deployment_mode import EnforcementConfigError
from mcc_core.trusted_time import (
    LocalTimeSource, RedisTimeSource, TimeTrustError, trusted_time_source_from_env,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def real_redis():
    from tests.ha._redis_lab import RealRedisServer
    server = RealRedisServer().start()
    yield server
    server.kill()


# ---- the clock survives a change of event loop ----

def test_the_redis_clock_keeps_working_in_a_later_event_loop(real_redis):
    ts = trusted_time_source_from_env({"MCC_TIME_TRUST_BACKEND": "redis", "MCC_REDIS_URL": real_redis.url})
    first = asyncio.run(ts.now())            # the throwaway startup loop
    second = asyncio.run(ts.now())           # the server loop
    assert second >= first


def test_non_vacuity_one_shared_client_breaks_in_the_later_loop(real_redis):
    """What the services had: one client, first used in a loop that ends."""
    import redis.asyncio as aioredis
    ts = RedisTimeSource(aioredis.from_url(real_redis.url))
    asyncio.run(ts.now())
    with pytest.raises(TimeTrustError, match="Event loop is closed"):
        asyncio.run(ts.now())


def test_rollback_detection_is_kept_across_loops(real_redis):
    import redis.asyncio as aioredis
    from tests.ha._redis_lab import ForgedClockRedisClient
    import time
    forged = [int(time.time())]
    ts = RedisTimeSource(client_factory=lambda: ForgedClockRedisClient(
        aioredis.from_url(real_redis.url), forged[0]), max_skew_seconds=3600,
        rollback_tolerance_seconds=1)
    asyncio.run(ts.now())
    forged[0] -= 60                          # the next loop's client reports an earlier time
    with pytest.raises(TimeTrustError, match="CLOCK_ROLLBACK_DETECTED"):
        asyncio.run(ts.now())


def test_exactly_one_of_client_or_factory():
    with pytest.raises(ValueError):
        RedisTimeSource()
    with pytest.raises(ValueError):
        RedisTimeSource(object(), client_factory=object)


# ---- enforcement requires the shared clock ----

def test_enforcement_refuses_the_local_clock():
    with pytest.raises(EnforcementConfigError, match="MCC_TIME_TRUST_BACKEND"):
        trusted_time_source_from_env({"MCC_DEPLOYMENT_MODE": "enforcement"})
    with pytest.raises(EnforcementConfigError):
        trusted_time_source_from_env({"MCC_DEPLOYMENT_MODE": "enforcement",
                                      "MCC_TIME_TRUST_BACKEND": "local"})
    assert isinstance(trusted_time_source_from_env({}), LocalTimeSource)


# ---- the egress proxy uses it, everywhere ----

def _egress(env):
    from tests._egress_harness import EgressHarness
    return EgressHarness(require_consensus=False, env=env)


def test_egress_proxy_uses_one_redis_clock_in_every_component(real_redis):
    hz = _egress({"MCC_TIME_TRUST_BACKEND": "redis", "MCC_REDIS_URL": real_redis.url})
    rt = hz.app.state.egress_service.rt
    ts = rt.time_source
    assert isinstance(ts, RedisTimeSource)
    client = rt.client
    assert client.time_source is ts and client.gate.time_source is ts
    assert client.approvals.time_source is ts and client.coordinator.time_source is ts
    assert hz.executor._authorization._time_source is ts    # the executor's own token check


def _allow(hz, tx):
    return hz.post(method="POST", url=hz.url("/charge"), body={"amount": 100},
                   actor="agent/egress", transaction_id=tx, idempotency_key=tx)


def test_egress_proxy_executes_with_a_working_redis_clock(real_redis):
    hz = _egress({"MCC_TIME_TRUST_BACKEND": "redis", "MCC_REDIS_URL": real_redis.url})
    body = _allow(hz, "t-ok").json()
    assert body["outcome"] == "ALLOW" and body["executed"], body
    assert hz.executor.count() == 1


def test_egress_proxy_executes_nothing_when_the_redis_clock_is_gone(real_redis):
    hz = _egress({"MCC_TIME_TRUST_BACKEND": "redis", "MCC_REDIS_URL": real_redis.url})
    real_redis.kill()
    body = _allow(hz, "t-down").json()
    assert not body["executed"], body
    assert hz.seen == [] and hz.executor.count() == 0


def test_egress_proxy_executes_nothing_on_a_skewed_redis_clock(real_redis):
    import redis.asyncio as aioredis
    from tests.ha._redis_lab import ForgedClockRedisClient
    import time
    hz = _egress({"MCC_TIME_TRUST_BACKEND": "redis", "MCC_REDIS_URL": real_redis.url})
    ts = hz.app.state.egress_service.rt.time_source
    ts._client_factory = lambda: ForgedClockRedisClient(
        aioredis.from_url(real_redis.url), int(time.time()) + 3600)   # one hour ahead
    ts._redis = None
    body = _allow(hz, "t-skew").json()
    assert not body["executed"], body
    assert hz.seen == [] and hz.executor.count() == 0


# ---- main.py uses it (fresh process, as uvicorn would import it) ----

_MAIN_PROBE = """
import main
from mcc_core.trusted_time import RedisTimeSource
m = main.mcc
ts = m.time_source
assert isinstance(ts, RedisTimeSource), type(ts)
g = m.governance
assert g is not None
assert g.time_source is ts and g.gate.time_source is ts
assert g.challenges.time_source is ts and g.coordinator.time_source is ts
print("WIRED")
"""


def test_main_uses_one_redis_clock_in_every_component(real_redis, tmp_path):
    import json
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    import base64
    keys = []
    for i in range(3):
        k = Ed25519PrivateKey.generate()
        raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys.append({"issuer_id": f"ev-{i}", "enabled": True,
                     "keys": [{"kid": f"ev-{i}", "public_key_b64": base64.b64encode(raw).decode()}]})
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps({"issuers": keys}))
    env = {k: v for k, v in os.environ.items() if not k.startswith("MCC_")}
    env.update(PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT)]),
               MCC_TIME_TRUST_BACKEND="redis", MCC_REDIS_URL=real_redis.url,
               MCC_AUDIT_LOG_PATH=str(tmp_path / "main.jsonl"),
               MCC_CONSENSUS_TRUST_CONFIG=str(trust), MCC_ALLOW_EPHEMERAL_SIGNING_KEY="true")
    r = subprocess.run([sys.executable, "-c", _MAIN_PROBE], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=60)
    assert "WIRED" in r.stdout, r.stderr[-3000:]


# ---- the governed client takes token times from the trusted clock ----

class _FixedClock:
    def __init__(self, t):
        self.t = t

    async def now(self):
        return self.t


class _BrokenClock:
    async def now(self):
        raise TimeTrustError("CLOCK_UNTRUSTED", "test clock down")


def test_governed_client_issues_tokens_at_the_trusted_time():
    import time
    from mcc_core.governed_client import GovernedMCCClient, default_demo_authority
    from mcc_core.proposed_action import ProposedAction
    t = int(time.time()) - 5
    seen = {}

    class Exec:
        async def execute(self, action, payload, **kw):
            seen["ran"] = True
            return {"ok": True}

    c = GovernedMCCClient(executor=Exec(), authority=default_demo_authority(), time_source=_FixedClock(t))
    issued = []
    orig = c.engine.issue_token

    def spy(**kw):
        tok = orig(**kw)
        issued.append(tok)
        return tok
    c.engine.issue_token = spy
    res = asyncio.run(c.submit(ProposedAction(
        actor="agent/ops", action="transfer_resource", resource="acct-1",
        payload={"amount": 100}, transaction_id="tx-1", idempotency_key="ik-1",
        nonce="n-1", correlation_id="c-1")))
    assert issued and issued[0]["iat"] == t, (res, issued)


def test_governed_client_executes_nothing_when_its_clock_cannot_vouch():
    from mcc_core.governed_client import GovernedMCCClient, default_demo_authority
    from mcc_core.proposed_action import ProposedAction
    ran = []

    class Exec:
        async def execute(self, *a, **kw):
            ran.append(1)
            return {"ok": True}

    c = GovernedMCCClient(executor=Exec(), authority=default_demo_authority(), time_source=_BrokenClock())
    res = asyncio.run(c.submit(ProposedAction(
        actor="agent/ops", action="transfer_resource", resource="acct-1",
        payload={"amount": 100}, transaction_id="tx-2", idempotency_key="ik-2",
        nonce="n-2", correlation_id="c-2")))
    assert not res.executed and ran == []
