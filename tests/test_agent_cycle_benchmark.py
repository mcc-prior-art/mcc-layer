"""Small correctness checks only. CI wall time is not a throughput target."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from benchmarks.agent_cycle import STAGES, run, stats, verify_records
from mcc_core import AuditLog


def test_percentiles_are_nearest_rank():
    assert stats([i * 1_000_000 for i in range(1, 101)]) == {
        "p50_ms": 50, "p95_ms": 95, "p99_ms": 99,
    }


@pytest.mark.parametrize("isolated", [False, True])
def test_disk_cycle_smoke(isolated):
    with TemporaryDirectory(dir=Path.cwd()) as directory:
        result = run(17, 4, Path(directory), isolated)
    assert result["verified_records"] == 17
    assert result["threads"] == 4
    assert ("cycle" in result) == (not isolated)
    for stage in STAGES:
        assert result[stage]["p99_ms"] >= result[stage]["p50_ms"]
        assert ("ops_s" in result[stage]) == isolated


def test_valid_prefix_cannot_hide_lost_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    log.append({"actor": "a", "jti": "one", "payload_hash": "h"})
    expected = [("a", "one", "h"), ("b", "two", "h")]
    assert AuditLog.verify_chain(str(path))
    with pytest.raises(RuntimeError, match="Missing"):
        verify_records(path, expected)
    log.append({"actor": "a", "jti": "one", "payload_hash": "h"})
    with pytest.raises(RuntimeError, match="duplicate"):
        verify_records(path, expected)


def test_changed_record_fails_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(str(path)).append({"actor": "a", "jti": "one", "payload_hash": "h"})
    path.write_text(json.dumps({**json.loads(path.read_text()), "actor": "b"}) + "\n")
    with pytest.raises(RuntimeError, match="hash chain"):
        verify_records(path, [("b", "one", "h")])


def test_invalid_agent_signature_aborts_run(monkeypatch):
    from benchmarks import agent_cycle

    verify = agent_cycle.verify_token
    other = agent_cycle.SigningKey.generate("other").public_key()

    def reject_request(token, public):
        return verify(token, other if "actor" in token else public)

    monkeypatch.setattr(agent_cycle, "verify_token", reject_request)
    with TemporaryDirectory(dir=Path.cwd()) as directory:
        with pytest.raises(RuntimeError, match="Unverified proposal"):
            run(1, 1, Path(directory))
        assert not (Path(directory) / "audit.jsonl").exists()
