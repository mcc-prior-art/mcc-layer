"""Audit-chain integrity on the egress proxy and on main.py.

Before this change only the gateway ran the integrity monitor. Reproduced on
``main`` at ``4cd7bdb``: after a same-length rewrite of a record in the middle
of the audit chain (the head record untouched, so ``<log>.head`` still
matches), the egress proxy kept executing (ALLOW, upstream +1) and main.py
kept issuing signed decision tokens (ALLOW).

Now both verify the chain at startup and periodically. While it is not
HEALTHY, nothing is issued (issuance boundary) and nothing is dispatched
(the coordinator's own dispatch boundary); each boundary is tested alone.
"""
from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

import httpx
import pytest

from mcc_core.audit import AuditLog
from mcc_core.audit_integrity import (
    AuditIntegrityMonitor,
    InMemoryIntegrityStateRegistry,
    IntegrityState,
)
from tests._agent_credentials import module_headers

INTEGRITY_ENV = {"MCC_REQUIRE_AUDIT_INTEGRITY": "1",
                 "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1"}


def _rewrite_a_middle_record(path: str) -> None:
    """Same-length, in-place rewrite of a record that is not the last one:
    ``<log>.head`` still matches, only a full chain verification notices."""
    lines = Path(path).read_text().splitlines(keepends=True)
    assert len(lines) >= 3, "need a record that is not the head"
    target = lines[1]
    i = target.index('"hash": "') + len('"hash": "')
    swapped = "0" if target[i] != "0" else "1"
    lines[1] = target[:i] + swapped + target[i + 1:]
    Path(path).write_text("".join(lines))
    assert AuditLog.verify_chain(path) is False


# ======================================================================
# egress proxy
# ======================================================================

@pytest.fixture()
def egress():
    from tests._egress_harness import EgressHarness
    return EgressHarness(require_consensus=False, env=dict(INTEGRITY_ENV))


def _charge(hz, amount=10):
    t = f"ai-{uuid.uuid4().hex[:8]}"
    return hz.post(method="POST", url=hz.url("/charge"), body={"amount": amount},
                   actor="agent/egress", transaction_id=t, idempotency_key=t)


def _egress_monitor(hz) -> AuditIntegrityMonitor:
    return hz.app.state.egress_service.rt.integrity_monitor


def _tamper_egress(hz):
    for _ in range(3):                      # enough records for a non-head rewrite
        assert _charge(hz).json()["executed"] is True
    _rewrite_a_middle_record(hz.settings.audit_log_path)
    assert asyncio.run(_egress_monitor(hz).verify_once()) == IntegrityState.UNHEALTHY


def test_egress_executes_while_the_chain_is_healthy(egress):
    hz = egress
    assert _egress_monitor(hz) is not None
    before = len(hz.seen)
    r = _charge(hz)
    assert r.status_code == 200 and r.json()["executed"] is True and len(hz.seen) == before + 1
    ready = hz.client.get("/ready").json()
    assert ready["checks"]["audit_integrity"] is True


def test_egress_sends_nothing_after_a_rewritten_record(egress):
    hz = egress
    _tamper_egress(hz)
    before, size = len(hz.seen), Path(hz.settings.audit_log_path).stat().st_size
    r = _charge(hz)
    assert r.status_code == 503 and r.json()["error_code"] == "DEPENDENCY_UNAVAILABLE"
    assert r.json()["executed"] is False
    assert len(hz.seen) == before                              # upstream untouched
    assert Path(hz.settings.audit_log_path).stat().st_size == size   # nothing appended
    ready = hz.client.get("/ready")
    assert ready.status_code == 503 and ready.json()["checks"]["audit_integrity"] is False


def test_egress_dispatch_boundary_alone_still_refuses(egress):
    """Issuance check removed: the coordinator's own check still refuses."""
    hz = egress
    _tamper_egress(hz)
    hz.app.state.egress_service.rt.client.integrity_monitor = None
    before = len(hz.seen)
    r = _charge(hz)
    assert r.json()["executed"] is False and len(hz.seen) == before


def test_egress_issuance_boundary_alone_still_refuses(egress):
    """Dispatch check removed: nothing is even signed."""
    hz = egress
    _tamper_egress(hz)
    hz.app.state.egress_service.rt.client.coordinator.integrity_monitor = None
    before = len(hz.seen)
    r = _charge(hz)
    assert r.json()["executed"] is False and len(hz.seen) == before


def test_egress_non_vacuity_without_either_boundary_the_rewrite_goes_unnoticed(egress):
    """Both checks removed (the state before this change): the same request
    on the same rewritten chain is executed. The refusals above are the monitor."""
    hz = egress
    _tamper_egress(hz)
    client = hz.app.state.egress_service.rt.client
    client.integrity_monitor = client.coordinator.integrity_monitor = None
    before = len(hz.seen)
    r = _charge(hz)
    assert r.json()["executed"] is True and len(hz.seen) == before + 1


def test_egress_approved_escalation_is_not_executed_after_a_rewrite(egress):
    hz = egress
    t = f"ai-{uuid.uuid4().hex[:8]}"
    fields = dict(method="POST", url=hz.url("/charge"), body={"amount": 10}, actor="agent/intern",
                  transaction_id=t, idempotency_key=t)
    rid = hz.post(**fields).json()["approval_request_id"]
    assert hz.approve(rid).json()["approved"]
    _tamper_egress(hz)
    before = len(hz.seen)
    r = hz.post(**fields, approval_id=rid)
    assert r.json()["executed"] is False and len(hz.seen) == before


def test_egress_reference_mode_without_the_setting_runs_no_monitor():
    from tests._egress_harness import EgressHarness
    hz = EgressHarness(require_consensus=False)
    assert _egress_monitor(hz) is None
    assert "audit_integrity" not in hz.client.get("/ready").json()["checks"]


# ======================================================================
# main.py
# ======================================================================

@pytest.fixture()
def main_app(tmp_path):
    import main
    from examples._demo_server import DemoServer, free_port
    saved = (main.mcc.audit, main.mcc.integrity_monitor, dict(main.mcc._idem_cache))
    main.mcc.audit = AuditLog(str(tmp_path / "main-audit.jsonl"))
    monitor = AuditIntegrityMonitor(main.mcc.audit, InMemoryIntegrityStateRegistry(),
                                    allow_empty_bootstrap=True)
    assert asyncio.run(monitor.run_startup_verification()) == IntegrityState.HEALTHY
    main.mcc.integrity_monitor = monitor
    port = free_port()
    srv = DemoServer(main.app, port)
    srv.start()
    yield main, f"http://127.0.0.1:{port}", monitor
    srv.stop()
    main.mcc.audit, main.mcc.integrity_monitor = saved[0], saved[1]
    main.mcc._idem_cache.clear()
    main.mcc._idem_cache.update(saved[2])


def _evaluate(base, idem=None):
    body = {"session_id": "bob", "intent": "send_payment", "args": {"amount": 100}}
    if idem:
        body["idempotency_key"] = idem
    return httpx.post(f"{base}/evaluate", headers=module_headers("agent/bob"), json=body, timeout=15)


def test_main_issues_tokens_while_the_chain_is_healthy(main_app):
    main, base, _ = main_app
    r = _evaluate(base).json()
    assert r["decision"] == "ALLOW" and r["decision_token"]
    assert httpx.get(f"{base}/health", timeout=15).json()["audit_integrity"] == "HEALTHY"


def test_main_issues_no_token_after_a_rewritten_record(main_app):
    main, base, monitor = main_app
    cached_key = f"ai-{uuid.uuid4().hex[:8]}"
    first = _evaluate(base, idem=cached_key).json()
    assert first["decision_token"]
    for _ in range(2):
        _evaluate(base)
    _rewrite_a_middle_record(main.mcc.audit.path)
    assert asyncio.run(monitor.verify_once()) == IntegrityState.UNHEALTHY
    size = Path(main.mcc.audit.path).stat().st_size
    r = _evaluate(base).json()
    assert r["decision"] == "DENY" and r["decision_token"] is None
    assert r["reason"].startswith("AUDIT_INTEGRITY_NOT_HEALTHY")
    # Not even the token cached under an idempotency key before the rewrite.
    cached = _evaluate(base, idem=cached_key).json()
    assert cached["decision"] == "DENY" and cached["decision_token"] is None
    assert Path(main.mcc.audit.path).stat().st_size == size          # nothing appended
    assert httpx.get(f"{base}/health", timeout=15).json()["audit_integrity"] == "UNHEALTHY"


def test_main_non_vacuity_without_the_monitor_the_rewrite_goes_unnoticed(main_app):
    main, base, monitor = main_app
    for _ in range(3):
        _evaluate(base)
    _rewrite_a_middle_record(main.mcc.audit.path)
    main.mcc.integrity_monitor = None
    r = _evaluate(base).json()
    assert r["decision"] == "ALLOW" and r["decision_token"]


def test_main_governance_pipeline_gives_its_coordinator_the_monitor():
    import os

    import main
    from mcc_core import DecisionEngine, SigningKey
    key = SigningKey.generate("ai-test")
    engine = DecisionEngine(signing_key=key, issuer="t", audience="t", policy_id="p",
                            policy_hash="sha256:p", token_ttl_seconds=60)
    monitor = object()
    pipeline = main.GovernancePipeline(
        signing_key=key, engine=engine, audit=AuditLog(os.devnull + ".ai"),
        trusted_evaluators={"e": key.public_key()}, threshold=1, audience="t",
        challenge_ttl=60, registries=main._build_governance_registries("memory", {}),
        integrity_monitor=monitor)
    assert pipeline.coordinator.integrity_monitor is monitor


# ======================================================================
# three services, three logs, one Redis
# ======================================================================

def test_each_service_has_its_own_redis_integrity_key(tmp_path):
    """Before: every service would build ``mcc:v1:{env}:integrity``. Three
    different logs on one key is an identity conflict that blocks all three."""
    from tests.ha._redis_lab import REDIS_AVAILABLE, RealRedisServer
    if not REDIS_AVAILABLE:
        pytest.skip("redis-server binary not available")
    from mcc_core.audit_integrity import integrity_monitor_from_env
    server = RealRedisServer().start()
    try:
        env = {"MCC_AUDIT_INTEGRITY_BACKEND": "redis", "MCC_REDIS_URL": server.url,
               "MCC_AUDIT_INTEGRITY_ALLOW_EMPTY_BOOTSTRAP": "1"}
        names = {"gateway": None, "main": "main", "egress": "egress"}
        logs = {}
        for service in names:
            logs[service] = AuditLog(str(tmp_path / f"{service}.jsonl"))
            for i in range(3):
                logs[service].append({"service": service, "i": i})

        async def workload():
            monitors = {s: integrity_monitor_from_env(env, logs[s], log_name=n)
                        for s, n in names.items()}
            keys = {s: m._registry._key for s, m in monitors.items()}
            states = {s: await m.verify_once() for s, m in monitors.items()}
            states = {s: await m.current_state() for s, m in monitors.items()}
            for m in monitors.values():
                await m.reset_connections_for_new_event_loop()
            return keys, states

        keys, states = asyncio.run(workload())
        assert keys["gateway"] == "mcc:v1:default:integrity"          # unchanged
        assert len(set(keys.values())) == 3
        assert all(st == IntegrityState.HEALTHY for st in states.values()), states
    finally:
        server.stop()
