"""One business transaction is executed once.

Before this change a crashed operation could be sent again under a new
idempotency key, and a restart with in-memory state made a used token
executable again.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from mcc_core import (
    ActuationStatus,
    AuditLog,
    DecisionEngine,
    EnforcementCoordinator,
    ExecutionGate,
    InMemoryIdempotencyRegistry,
    InMemoryNonceRegistry,
    InMemoryVelocityRegistry,
    RedisIdempotencyRegistry,
    SigningKey,
    VelocityLimit,
)
from tests.test_idempotency import IdemFakeRedis

run = asyncio.run
KEY = SigningKey.generate("k")
ENGINE = DecisionEngine(signing_key=KEY, issuer="mcc", audience="g", policy_id="p",
                        policy_hash="sha256:p", token_ttl_seconds=60)
PAYLOAD = {"amount": 100}


class Service:
    """A coordinator over one audit file. A new instance is a restart."""

    def __init__(self, tmp_path, *, idempotency=None, limits=()):
        self.calls, self.fail = [], False
        self.path = str(tmp_path / "audit.jsonl")
        self.coord = EnforcementCoordinator(
            gate=ExecutionGate(trusted_keys={KEY.kid: KEY.public_key()}, audience="g",
                               nonce_registry=InMemoryNonceRegistry(), policy_hash="sha256:p"),
            idempotency=idempotency or InMemoryIdempotencyRegistry(),
            velocity=InMemoryVelocityRegistry(), audit=AuditLog(self.path),
            velocity_limits_for=lambda _action: list(limits))

    @staticmethod
    def token(idem="op-1", tx="tx-1", actor="agent/a", action="pay", resource="acct-1",
              tenant="t1", payload=None):
        return ENGINE.issue_token(
            verdict="ALLOW", subject=actor, actor_id=actor, action=action, resource_id=resource,
            payload=payload or PAYLOAD, idempotency_key=idem, transaction_id=tx, tenant_id=tenant)

    async def send(self, token=None, *, payload=None, **kw):
        token = token or self.token(payload=payload, **kw)

        async def executor():
            self.calls.append(token["idempotency_key"])
            if self.fail:
                raise RuntimeError("connection lost")
            return "ok"

        return await self.coord.enforce(token=token, action=token["action"],
                                        payload=payload or PAYLOAD, executor=executor)


@pytest.fixture(params=["memory", "redis"])
def svc(request, tmp_path):
    redis = RedisIdempotencyRegistry(IdemFakeRedis({})) if request.param == "redis" else None
    return Service(tmp_path, idempotency=redis)


def _blocked(res):
    return res.status == ActuationStatus.BLOCKED and "TRANSACTION_ALREADY_USED" in res.reason


def test_a_crashed_operation_cannot_be_resent_under_a_new_key(svc):
    svc.fail = True
    assert run(svc.send()).status == ActuationStatus.EXECUTION_FAILED
    svc.fail = False
    assert _blocked(run(svc.send(idem="op-1-retry")))
    assert _blocked(run(svc.send(idem="op-1-retry-2", payload={"amount": 99})))
    assert svc.calls == ["op-1"]


def test_an_executed_transaction_cannot_be_repeated(svc):
    assert run(svc.send()).executed
    assert _blocked(run(svc.send(idem="op-2")))
    assert svc.calls == ["op-1"]


def test_concurrent_keys_for_one_transaction_execute_once(svc):
    async def go():
        return await asyncio.gather(*(svc.send(idem=f"op-{i}") for i in range(20)))

    results = run(go())
    assert sum(r.executed for r in results) == 1 and len(svc.calls) == 1


@pytest.mark.parametrize("other", [
    dict(tx="tx-2"), dict(tx=None), dict(actor="agent/b"), dict(action="refund"),
    dict(resource="acct-2"), dict(tenant="t2")], ids=lambda d: next(iter(d)))
def test_other_transactions_are_not_affected(svc, other):
    assert run(svc.send()).executed
    assert run(svc.send(idem="op-2", **other)).executed


def test_the_key_of_a_refused_duplicate_stays_free(svc):
    assert run(svc.send()).executed
    assert _blocked(run(svc.send(idem="op-2")))
    assert run(svc.send(idem="op-2", tx="tx-2")).executed


def test_an_attempt_blocked_before_dispatch_does_not_use_the_transaction_up(tmp_path):
    s = Service(tmp_path, limits=[VelocityLimit(name="cap", window_seconds=60, max_count=1)])
    assert run(s.send(idem="a", tx="tx-a")).executed
    assert run(s.send(idem="b", tx="tx-b")).status == ActuationStatus.BLOCKED
    s.coord.velocity_limits_for = lambda _action: []
    assert run(s.send(idem="b2", tx="tx-b")).executed


def test_a_caller_key_cannot_pose_as_a_transaction_record(svc):
    res = run(svc.send(idem="mcc-txn:sha256:" + "0" * 64))
    assert res.reason.startswith("RESERVED_IDEMPOTENCY_KEY") and svc.calls == []


# ---- restart with in-memory state ----

def test_a_used_token_stays_used_after_a_restart(tmp_path):
    first, token = Service(tmp_path), Service.token()
    assert run(first.send(token)).executed
    again = Service(tmp_path)
    assert run(again.send(token)).status == ActuationStatus.BLOCKED
    assert _blocked(run(again.send(idem="new-key")))
    assert again.calls == []
    assert run(again.send(idem="new", tx="tx-new")).executed      # the service still works


def test_an_unknown_outcome_survives_a_restart(tmp_path):
    first = Service(tmp_path)
    first.fail = True
    run(first.send())
    res = run(Service(tmp_path).send())
    assert res.status == ActuationStatus.BLOCKED and "UNKNOWN" in res.reason


def test_an_operation_that_was_never_sent_can_run_after_a_restart(tmp_path):
    first = Service(tmp_path)

    async def no(*_a, **_k):
        return False
    first.coord.idempotency.commit_dispatch = no
    assert run(first.send()).status == ActuationStatus.BLOCKED and first.calls == []
    assert run(Service(tmp_path).send()).executed


def test_a_tampered_history_executes_nothing(tmp_path):
    first = Service(tmp_path)
    run(first.send())
    path = Path(first.path)
    lines = path.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["idempotency_key"] = "something-else"
    path.write_text("\n".join([json.dumps(entry), *lines[1:]]) + "\n")
    s = Service(tmp_path)
    res = run(s.send(idem="x", tx="tx-x"))
    assert res.reason.startswith("DISPATCH_HISTORY_UNAVAILABLE") and s.calls == []


def test_the_history_is_read_once(tmp_path, monkeypatch):
    import mcc_core.coordinator as mod
    reads = []
    real = mod._dispatches_in
    monkeypatch.setattr(mod, "_dispatches_in", lambda p: reads.append(p) or real(p))
    s = Service(tmp_path)

    async def go():
        await asyncio.gather(*(s.send(idem=f"i{n}", tx=f"t{n}") for n in range(5)))
        await s.send(idem="last", tx="last")

    run(go())
    assert len(reads) == 1 and len(s.calls) == 6
