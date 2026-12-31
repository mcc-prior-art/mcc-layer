"""main.py /evaluate: an idempotency key stands for ONE operation.

Before this fix the cache key was (tenant, actor, idempotency_key) only. The
same agent could evaluate amount=100, reuse the key with amount=1000000 and
receive the stored ALLOW: no policy evaluation and no audit record of the
second request. The token itself stayed bound to amount=100, so a gate that
verifies the payload hash refuses it; a caller acting on the verdict alone was
misled.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path

import pytest

import main

run = asyncio.run
BASE = {"amount": 100, "currency": "EUR", "beneficiary_id": "vendor-1"}


def _key() -> str:
    return f"idem-{uuid.uuid4().hex}"


def _req(key, *, intent="send_payment", args=None, resource="acct-1", session="alice"):
    return main.EvaluateRequest(session_id=session, intent=intent, resource=resource,
                                args=dict(BASE) if args is None else args, idempotency_key=key)


def _eval(req, *, tenant="t1", actor=None):
    return run(main.mcc.evaluate(tenant, req, actor=actor))


def _audit():
    path = Path(main.mcc.audit.path)
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []


def _assert_conflict(out):
    assert out.decision == main.Decision.DENY
    assert out.decision_token is None
    assert out.reason.startswith("IDEMPOTENCY_KEY_CONFLICT")


@pytest.mark.parametrize("changed", [
    {"args": {**BASE, "amount": 1_000_000}},
    {"args": {**BASE, "amount": 101}},
    {"args": {**BASE, "beneficiary_id": "attacker"}},
    {"args": {**BASE, "currency": "USD"}},
    {"args": {**BASE, "note": "extra field"}},
    {"args": {k: v for k, v in BASE.items() if k != "currency"}},
    {"args": {**BASE, "amount": "100"}},
    {"intent": "delete_records"},
    {"resource": "acct-2"},
    {"resource": None},
], ids=["amount-1m", "amount-101", "recipient", "currency", "extra-field", "dropped-field",
        "amount-type", "action", "resource", "resource-dropped"])
def test_same_key_with_a_different_operation_is_denied_and_audited(changed):
    key = _key()
    first = _eval(_req(key))
    assert first.decision == main.Decision.ALLOW and first.decision_token is not None
    before = len(_audit())

    out = _eval(_req(key, **changed))
    _assert_conflict(out)

    new = _audit()[before:]
    assert len(new) == 1
    assert new[0]["decision"] == "DENY" and new[0]["trace_id"] == out.trace_id
    assert new[0]["reason"].startswith("IDEMPOTENCY_KEY_CONFLICT")
    assert main.AuditLog.verify_chain(main.mcc.audit.path)

    # The refusal neither replaces nor removes the original answer.
    again = _eval(_req(key))
    assert again.decision_token == first.decision_token


def test_identical_retry_is_served_from_the_cache():
    key = _key()
    first = _eval(_req(key))
    reordered = dict(reversed(list(BASE.items())))      # same operation, other key order
    assert _eval(_req(key, args=reordered)).decision_token == first.decision_token


def test_control_a_new_key_is_evaluated_by_policy():
    out = _eval(_req(_key(), args={**BASE, "amount": 1_000_000}))
    assert out.decision != main.Decision.ALLOW
    assert not out.reason.startswith("IDEMPOTENCY_KEY_CONFLICT")


def test_key_is_usable_for_another_operation_after_expiry():
    key = _key()
    _eval(_req(key))
    slot = ("t1", "agent/alice", key)
    _, stored = main.mcc._idem_cache[slot]
    main.mcc._idem_cache[slot] = (0.0, stored)
    out = _eval(_req(key, args={**BASE, "amount": 50}))
    assert out.decision == main.Decision.ALLOW and out.decision_token is not None


def test_conflict_stays_denied_when_the_audit_log_is_unwritable(monkeypatch):
    key = _key()
    _eval(_req(key))

    def broken(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(main.mcc.audit, "append", broken)
    _assert_conflict(_eval(_req(key, args={**BASE, "amount": 1_000_000})))


def test_concurrent_different_operations_release_one_token(monkeypatch):
    """Both requests miss the cache before either has finished."""
    key = _key()
    original = main.mcc.local_fallback.evaluate

    async def scenario():
        started, release = [], asyncio.Event()

        async def slow(*, req):
            started.append(req.args["amount"])
            if len(started) == 2:
                release.set()
            await release.wait()
            return await original(req=req)

        monkeypatch.setattr(main.mcc.local_fallback, "evaluate", slow)
        out = await asyncio.wait_for(asyncio.gather(
            main.mcc.evaluate("t1", _req(key)),
            main.mcc.evaluate("t1", _req(key, args={**BASE, "amount": 200})),
        ), timeout=10)
        assert sorted(started) == [100, 200]            # neither was served from the cache
        return out

    out = run(scenario())
    assert sum(o.decision_token is not None for o in out) == 1
    _assert_conflict(next(o for o in out if o.decision_token is None))


def test_principals_and_keys_containing_the_separator_do_not_share_an_entry():
    """``agent/x`` + key ``y:k`` and ``agent/x:y`` + key ``k`` used to join to
    the same string, which handed one principal the other's token."""
    k = _key()
    a = _eval(_req(k), actor="agent/x:y")
    b = _eval(_req(f"y:{k}"), actor="agent/x")
    assert a.decision_token["sub"] == "agent/x:y"
    assert b.decision_token["sub"] == "agent/x"
    assert a.decision_token["jti"] != b.decision_token["jti"]
