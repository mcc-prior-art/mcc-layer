"""One principal can collect only a limited number of refusals per window.

Before this change an agent could search for the edges of the egress policy
(hosts, paths, amounts) as fast as it could send requests.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from egress_proxy.app import EgressService
from egress_proxy.config import EgressSettings
from egress_proxy.models import HTTPExecuteRequest, Outcome
from egress_proxy.refusal_limit import RefusalLimiter
from egress_proxy.runtime import EgressRuntime
from mcc_core import AuditLog, InMemoryVelocityRegistry, Verdict
from mcc_core.velocity import VelocityOutcome
from tests._egress_harness import EgressHarness

run = asyncio.run
HOST = "93.184.216.34"
LIMIT = 3


def _service(tmp_path, *, max_refusals=LIMIT, raises=None):
    settings = EgressSettings(
        mcc_env="dev", api_key="agent-key", operator_api_key="op-key",
        allowed_hosts=HOST, allowed_methods="get,post", max_amount=5000,
        max_refusals=max_refusals, audit_log_path=str(tmp_path / "audit.jsonl"))
    svc = EgressService(EgressRuntime(settings, env={}))
    svc.calls = []

    async def execute(action, payload, **_kw):
        await asyncio.sleep(0)
        svc.calls.append(payload)
        if raises:
            raise raises
        return {"upstream_status": 200}

    svc.rt.executor.execute = execute
    return svc


class Clock:
    """The service's registry on a clock the test moves."""

    def __init__(self, svc):
        self.now = 1000.0
        inner, clock = InMemoryVelocityRegistry(), self

        class Registry:
            async def reserve(self, limit, descriptor, *, now=None):
                return await inner.reserve(limit, descriptor, now=clock.now)

            async def release(self, limit, descriptor, *, now=None):
                return await inner.release(limit, descriptor, now=now)

        svc.rt.refusal_limiter._registry = Registry()


_n = iter(range(10**6))


async def _send(svc, **over):
    i = next(_n)
    base = dict(method="POST", url=f"https://{HOST}/charge", body={"amount": 100},
                actor="agent/egress", resource="acct-1", transaction_id=f"t{i}",
                idempotency_key=f"i{i}", correlation_id=f"corr-{i}")
    return await svc.handle(HTTPExecuteRequest(**{**base, **over}))


def _refused(svc, **over):
    return _send(svc, **{"method": "DELETE", **over})


def _records(svc):
    path = Path(svc.settings.audit_log_path)
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def _is_limited(answer):
    resp, status = answer
    return (status == 429 and resp.error_code == "REFUSAL_LIMIT_EXCEEDED"
            and resp.outcome == Outcome.DENY and not resp.executed)


@pytest.mark.parametrize("probe", [
    dict(method="DELETE"), dict(body={"amount": -5}), dict(url="https://evil.example/x"),
    dict(url=f"https://u:p@{HOST}/charge"),
], ids=["policy-deny", "bad-amount", "ssrf", "malformed"])
def test_refusals_stop_being_answered_at_the_limit(tmp_path, probe):
    svc = _service(tmp_path)

    async def go():
        return [await _send(svc, **probe) for _ in range(LIMIT + 2)], await _send(svc)

    probes, valid = run(go())
    assert not any(_is_limited(a) for a in probes[:LIMIT])
    assert all(_is_limited(a) for a in probes[LIMIT:])
    # The principal is stopped, so a request the policy allows is not sent either.
    assert _is_limited(valid) and svc.calls == []


def test_without_the_limit_probing_never_stops(tmp_path):
    svc = _service(tmp_path, max_refusals=0)

    async def go():
        return [await _refused(svc) for _ in range(LIMIT * 5)], await _send(svc)

    probes, valid = run(go())
    assert not any(_is_limited(a) for a in probes) and valid[0].executed


def test_concurrent_probes_cannot_collect_more_refusals_than_the_limit(tmp_path):
    svc = _service(tmp_path)

    async def go():
        return await asyncio.gather(*(_refused(svc) for _ in range(25)))

    answers = run(go())
    assert sum(not _is_limited(a) for a in answers) == LIMIT


def test_the_limit_belongs_to_one_principal(tmp_path):
    svc = _service(tmp_path)

    async def go():
        for _ in range(LIMIT + 1):
            last = await _send(svc, actor="agent/noisy", url="https://evil.example/x")
        return last, await _send(svc)

    noisy, other = run(go())
    assert _is_limited(noisy) and other[0].executed and len(svc.calls) == 1


def test_only_refusals_count(tmp_path):
    svc = _service(tmp_path)

    async def go():
        done = [await _send(svc) for _ in range(LIMIT * 3)]
        held = [await _send(svc, actor="agent/intern") for _ in range(LIMIT * 3)]
        return done, held

    done, held = run(go())
    assert all(r.executed for r, _ in done)
    assert all(r.outcome == Outcome.ESCALATE for r, _ in held)


def test_an_upstream_failure_does_not_count(tmp_path):
    svc = _service(tmp_path, raises=RuntimeError("boom"))
    svc.rt.executor.pop_error = lambda _cid: "UPSTREAM_ERROR"

    async def go():
        return [await _send(svc) for _ in range(LIMIT * 3)]

    answers = run(go())
    assert all(r.outcome == Outcome.UPSTREAM_ERROR for r, _ in answers)
    assert len(svc.calls) == LIMIT * 3


def test_the_principal_is_served_again_when_refusals_leave_the_window(tmp_path):
    svc = _service(tmp_path)
    clock = Clock(svc)

    async def go():
        for _ in range(LIMIT):
            await _refused(svc)
        blocked = await _send(svc)
        clock.now += svc.settings.refusal_window_seconds - 1
        still = await _send(svc)
        clock.now += 2
        return blocked, still, await _send(svc)

    blocked, still, again = run(go())
    assert _is_limited(blocked) and _is_limited(still)
    assert again[0].executed and len(svc.calls) == 1


def test_the_audit_chain_names_the_principal_once_per_window(tmp_path):
    svc = _service(tmp_path)
    clock = Clock(svc)

    async def flood():
        for _ in range(LIMIT + 20):
            await _refused(svc)

    def notices():
        return [r for r in _records(svc) if r.get("error_code") == "REFUSAL_LIMIT_EXCEEDED"]

    run(flood())
    assert len(_records(svc)) == LIMIT + 1 and len(notices()) == 1
    assert notices()[0]["kind"] == "egress_request_refused"
    assert notices()[0]["actor_id"] == "agent/egress"
    clock.now += svc.settings.refusal_window_seconds + 1
    run(flood())
    assert len(notices()) == 2
    assert AuditLog.verify_chain(svc.settings.audit_log_path)
    assert b"mcc_refusal_limited_total 40.0" in svc.metrics.render()[0]


def test_an_unavailable_registry_fails_closed(tmp_path):
    svc = _service(tmp_path)

    class Down:
        async def reserve(self, *_a, **_k):
            return VelocityOutcome(Verdict.DENY, "velocity registry unavailable", reserved=False)

    svc.rt.refusal_limiter = RefusalLimiter(
        Down(), tenant_id="t", max_refusals=LIMIT, window_seconds=60)
    resp, status = run(_send(svc))
    assert status == 503 and resp.error_code == "DEPENDENCY_UNAVAILABLE"
    assert not resp.executed and svc.calls == []


def test_a_limited_agent_does_not_lose_its_approval():
    h = EgressHarness(require_consensus=False, max_refusals=2)
    op = dict(method="POST", url=h.url(), body={"amount": 5}, actor="agent/intern",
              transaction_id="t", idempotency_key="i")
    held = h.post(**op).json()
    assert held["outcome"] == "ESCALATE"
    rid = held["approval_request_id"]
    assert h.approve(rid).status_code == 200
    for i in range(2):
        r = h.post(**{**op, "url": h.url("/x?probe=1"), "idempotency_key": f"p{i}"})
        assert r.status_code == 403
    limited = h.post(**op, approval_id=rid)
    assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
    assert h.seen == []
    h.app.state.egress_service.rt.refusal_limiter = None      # the window has passed
    assert h.post(**op, approval_id=rid).json()["executed"] and len(h.seen) == 1


@pytest.mark.parametrize("bad", [dict(max_refusals=-1), dict(refusal_window_seconds=0)])
def test_nonsense_settings_refuse_to_load(bad):
    with pytest.raises(ValidationError):
        EgressSettings(**bad)
