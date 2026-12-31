"""The audit log notices when recorded entries disappear.

A hash chain is consistent after its newest records are cut off, and after a
full rewrite. Two references catch that: ``<path>.head`` next to the log, and
the head the integrity monitor keeps in its registry (Redis in a pilot), which
an attacker on the log's volume cannot reach.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil

import pytest

from mcc_core.audit import AuditCorruptionError, AuditLog
from mcc_core.audit_integrity import (
    AuditIntegrityMonitor,
    InMemoryIntegrityStateRegistry,
    IntegrityState,
    RedisIntegrityStateRegistry,
)
from tests.test_audit_integrity import _FakeRedis

run = asyncio.run
HEALTHY, UNHEALTHY = IntegrityState.HEALTHY, IntegrityState.UNHEALTHY


@pytest.fixture
def log(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    for i in range(5):
        log.append({"seq": i})
    return log


def _lines(log):
    return open(log.path, encoding="utf-8").read().splitlines()


def _write(log, lines):
    with open(log.path, "w", encoding="utf-8") as fh:  # same inode, like an attacker's edit
        fh.write("".join(line + "\n" for line in lines))


def _truncate(log):
    _write(log, _lines(log)[:-2])


def _rewrite(log):
    """Erase one record and re-chain the rest: a valid chain of the same shape."""
    prev, out = "GENESIS", []
    for e in map(json.loads, _lines(log)):
        if e["seq"] == 2:
            continue
        body = {**{k: v for k, v in e.items() if k != "hash"}, "prev_hash": prev}
        prev = AuditLog._entry_hash(prev, body)
        out.append(json.dumps({**body, "hash": prev}, sort_keys=True))
    _write(log, out)


def _rewrite_and_regrow(log):
    _rewrite(log)
    os.remove(log.path + ".head")
    for i in range(20):
        AuditLog(log.path).append({"seq": 100 + i})


TAMPER = [_truncate, _rewrite, lambda log: os.remove(log.path)]


# ---- the head file ----

@pytest.mark.parametrize("tamper", TAMPER, ids=["truncate", "rewrite", "delete"])
def test_verification_fails_and_nothing_is_appended(log, tamper):
    assert AuditLog.verify_chain(log.path)
    tamper(log)
    before = os.path.exists(log.path) and _lines(log)
    assert not AuditLog.verify_chain(log.path)
    for writer in (log, AuditLog(log.path)):               # running and restarted
        with pytest.raises(AuditCorruptionError):
            writer.append({"seq": 99})
    assert (os.path.exists(log.path) and _lines(log)) == before


def test_the_tampered_logs_were_consistent_in_themselves(log):
    """Non-vacuity: without the head these pass, as they did before."""
    for tamper in (_truncate, _rewrite):
        tamper(log)
        os.remove(log.path + ".head")
        assert AuditLog.verify_chain(log.path)
        log.append({"seq": 9})


@pytest.mark.parametrize("content", [b"garbage", b"5:", b"-3:abc", b"999999999:abc", b"\x00\xff"])
def test_an_unusable_head_fails(log, content):
    open(log.path + ".head", "wb").write(content)
    assert not AuditLog.verify_chain(log.path)
    with pytest.raises(AuditCorruptionError):
        log.append({"seq": 9})


def test_a_head_left_behind_by_a_crash_is_accepted_and_caught_up(log):
    old = open(log.path + ".head", "rb").read()
    log.append({"seq": 5})
    log.append({"seq": 6})
    open(log.path + ".head", "wb").write(old)
    assert AuditLog.verify_chain(log.path)
    log.append({"seq": 7})
    _truncate(log)
    assert not AuditLog.verify_chain(log.path)


def test_a_log_from_before_heads_is_accepted_and_then_covered(log):
    os.remove(log.path + ".head")
    assert AuditLog.verify_chain(log.path)
    AuditLog(log.path).append({"seq": 5})
    _truncate(log)
    assert not AuditLog.verify_chain(log.path)


def test_records_longer_than_one_read_are_found(tmp_path):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    for n in (10, 5000, 70000, 3):
        log.append({"data": "é" * n})
    assert AuditLog.verify_chain(log.path) and len(_lines(log)) == 4


def test_a_failed_head_write_leaves_no_record(log, monkeypatch):
    before = _lines(log)
    monkeypatch.setattr(os, "pwrite", lambda *_a: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        log.append({"seq": 9})
    monkeypatch.undo()
    assert _lines(log) == before and AuditLog.verify_chain(log.path)


# ---- the head outside the log's storage ----

@pytest.fixture(params=["memory", "redis"])
def new_monitor(request, log):
    registry, store = InMemoryIntegrityStateRegistry(), {}

    def make():
        """A monitor as after a restart, over the same registry."""
        reg = registry if request.param == "memory" else RedisIntegrityStateRegistry(
            _FakeRedis(store), key="mcc:test")
        return AuditIntegrityMonitor(AuditLog(log.path), reg)
    return make


@pytest.mark.parametrize("tamper", [_truncate, _rewrite, _rewrite_and_regrow],
                         ids=["truncate", "rewrite", "rewrite-and-regrow"])
def test_the_monitor_catches_an_attacker_who_also_removes_the_head(log, new_monitor, tamper):
    assert run(new_monitor().verify_once()) == HEALTHY
    tamper(log)
    if os.path.exists(log.path + ".head"):
        os.remove(log.path + ".head")
    assert AuditLog.verify_chain(log.path)                   # nothing local shows it
    for _ in range(2):                                       # and it does not heal
        monitor = new_monitor()
        assert run(monitor.verify_once()) == UNHEALTHY
        assert run(monitor.current_state()) == UNHEALTHY


def test_a_growing_log_stays_healthy(log, new_monitor):
    for i in range(4):
        assert run(new_monitor().verify_once()) == HEALTHY
        log.append({"seq": 10 + i})


def test_records_since_the_last_pass_are_the_window(log, new_monitor):
    """What the outside reference does not cover, stated as a test."""
    assert run(new_monitor().verify_once()) == HEALTHY
    log.append({"seq": 5})
    _write(log, _lines(log)[:-1])
    os.remove(log.path + ".head")
    assert run(new_monitor().verify_once()) == HEALTHY


def test_a_copy_of_the_log_verifies_without_its_head(log, tmp_path):
    shutil.copy(log.path, tmp_path / "export.jsonl")
    assert AuditLog.verify_chain(str(tmp_path / "export.jsonl"))
