"""Local contention must not bypass the process lock or durable writes."""

import json
import multiprocessing
import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from mcc_core import audit


def test_shared_path_no_polling(tmp_path, monkeypatch):
    path = str(tmp_path / "journal")
    writers = [audit.AuditLog(path) for _ in range(8)]
    start = threading.Barrier(len(writers))
    sync = os.fsync
    synced = []

    def track_sync(fd):
        sync(fd)
        synced.append(fd)

    def unexpected_sleep(seconds):
        pytest.fail(f"local writers polled flock for {seconds}s")

    def write(i):
        start.wait(timeout=10)
        for j in range(10):
            writers[i].append({"id": i * 10 + j})

    monkeypatch.setattr(audit.os, "fsync", track_sync)
    monkeypatch.setattr(audit.time, "sleep", unexpected_sleep)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, range(8)))
    assert len(synced) == 80 + 1  # every append, and the creation of the head file
    assert audit.AuditLog.verify_chain(path)
    with open(path, encoding="utf-8") as journal:
        assert sorted(json.loads(row)["id"] for row in journal) == list(range(80))


def test_local_timeout_and_recovery(tmp_path):
    path = str(tmp_path / "journal")
    writer = audit.AuditLog(path, lock_timeout_seconds=0)
    with audit.AuditLog(path)._locked():
        with pytest.raises(audit.AuditLockError, match="local audit lock"):
            writer.append({"id": 1})
        assert not os.path.exists(path)
        audit.AuditLog(path + ".other", lock_timeout_seconds=0).append({"id": 2})
    assert writer.append({"id": 3})["prev_hash"] == audit.GENESIS


def test_fork_does_not_inherit_local_mutex(tmp_path):
    writer = audit.AuditLog(str(tmp_path / "journal"), lock_timeout_seconds=1)
    # Hold only the process-local mutex. A real sidecar lock must still block.
    with audit._local_lock(writer.lock_path):
        child = multiprocessing.get_context("fork").Process(
            target=writer.append, args=({"id": 1},)
        )
        child.start()
        child.join(timeout=5)
        if child.is_alive():
            child.kill()
            child.join()
        assert child.exitcode == 0
    assert writer.append({"id": 2})["prev_hash"] != audit.GENESIS
    assert writer.verify_chain(writer.path)
