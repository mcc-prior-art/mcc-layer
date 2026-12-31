"""The gate authorizes one named operation, judged by its own clock, once.

Before this change the gate verified a token for a caller that did not say what
it was executing, a short nonce cap let a used token be verified again, and
``enforce(now=...)`` executed a token that had expired an hour earlier.
"""
from __future__ import annotations

import ast
import asyncio
import time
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
    SigningKey,
)

run = asyncio.run
ROOT = Path(__file__).resolve().parents[1]
OP = {"action": "send_payment", "payload": {"amount": 1}}


@pytest.fixture
def parts():
    key = SigningKey.generate("k")
    engine = DecisionEngine(signing_key=key, issuer="mcc", audience="g", policy_id="p",
                            policy_hash="sha256:p", token_ttl_seconds=60)

    def gate(**kw):
        return ExecutionGate(trusted_keys={key.kid: key.public_key()}, audience="g",
                             nonce_registry=InMemoryNonceRegistry(), policy_hash="sha256:p", **kw)

    def token(**kw):
        return engine.issue_token(verdict="ALLOW", subject="a", idempotency_key="i",
                                  tenant_id="t", **OP, **kw)
    return gate, token


@pytest.mark.parametrize("given", [{}, {"action": OP["action"]}, {"payload": OP["payload"]}],
                         ids=["nothing", "action-only", "payload-only"])
def test_the_gate_needs_the_operation(parts, given):
    gate, token = parts
    g, t = gate(), token()
    refused = run(g.verify(t, **given))
    assert not refused.allowed and refused.reason.startswith("OPERATION_REQUIRED")
    # The refusal did not burn the nonce: the named operation still verifies, once.
    assert run(g.verify(t, **OP)).allowed
    assert not run(g.verify(t, **OP)).allowed


def test_an_empty_payload_is_still_a_named_payload(parts):
    gate, token = parts
    refused = run(gate().verify(token(), action=OP["action"], payload={}))
    assert refused.reason.startswith("PAYLOAD_HASH_MISMATCH")


@pytest.mark.parametrize("cap", [0, 1, 30, 59, 60, 300])
def test_the_nonce_record_never_expires_before_the_token(parts, cap):
    gate, _ = parts
    for remaining in (1, 60, 3600):
        ttl = gate(nonce_ttl_seconds=cap)._nonce_ttl(1000 + remaining, 1000)
        assert remaining < ttl <= max(remaining + 30, 1)


def test_a_used_token_stays_used_under_a_short_cap(parts):
    gate, token = parts
    g, t = gate(nonce_ttl_seconds=1), token()
    assert run(g.verify(t, **OP)).allowed
    time.sleep(1.2)
    again = run(g.verify(t, **OP))
    assert not again.allowed and "NONCE_REJECTED" in again.reason


def _enforce(gate, tok, tmp_path, *, now=None, **kw):
    calls = []

    async def executor():
        calls.append(1)

    coord = EnforcementCoordinator(
        gate=gate, idempotency=InMemoryIdempotencyRegistry(), velocity=InMemoryVelocityRegistry(),
        audit=AuditLog(str(tmp_path / "a.jsonl")), **kw)
    return run(coord.enforce(token=tok, executor=executor, now=now, **OP)), calls


def test_the_caller_cannot_choose_the_clock(parts, tmp_path):
    gate, token = parts
    past = int(time.time()) - 3600
    res, calls = _enforce(gate(), token(now=past), tmp_path, now=past + 1)
    assert res.status == ActuationStatus.BLOCKED and calls == []
    assert res.reason.startswith("CALLER_TIME_REFUSED")
    # Even a correct time is refused: the point is who supplies it.
    res, calls = _enforce(gate(), token(), tmp_path, now=int(time.time()))
    assert calls == [] and res.reason.startswith("CALLER_TIME_REFUSED")


def test_the_refusal_is_what_stops_the_expired_token(parts, tmp_path):
    """Control: with the test-only switch the same call executes."""
    gate, token = parts
    past = int(time.time()) - 3600
    res, calls = _enforce(gate(), token(now=past), tmp_path, now=past + 1, allow_caller_time=True)
    assert res.executed and calls == [1]


def test_a_current_token_executes_without_a_caller_clock(parts, tmp_path):
    gate, token = parts
    res, calls = _enforce(gate(), token(), tmp_path)
    assert res.executed and calls == [1]


def test_no_shipped_code_enables_or_passes_a_caller_clock():
    offenders = []
    for top in ("src", "gateway", "egress_proxy", "pilot", "examples", "main.py", "scripts", "tools"):
        base = ROOT / top
        for path in [base] if base.is_file() else base.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                kws = {k.arg for k in node.keywords}
                name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                if "allow_caller_time" in kws or (name == "enforce" and "now" in kws):
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert offenders == []
