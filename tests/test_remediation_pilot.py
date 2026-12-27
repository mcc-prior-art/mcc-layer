"""Regression checks for synthetic remediation through the real MCC gate."""

import asyncio
import json

import pytest

from examples import remediation_pilot as demo


def test_two_independent_approvals_one_change(tmp_path):
    summary = demo.run(tmp_path)
    assert summary["results"] == {
        "no_permission": "NO_TOKEN", "unknown_actor": "NO_TOKEN",
        "wrong_action": "NO_TOKEN", "outside_scope": "NO_TOKEN",
        "changed_asset": "PAYLOAD_HASH_MISMATCH", "changed_report": "PAYLOAD_HASH_MISMATCH",
        "different_actor": "SCOPE_DENIED", "approved": "VERIFIED",
        "replay": "NONCE_REJECTED", "second_agent": "ALREADY_ENABLED",
    }
    assert summary["changes"] == 1
    assert summary["audit_valid"]
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [event["gate"] for event in events] == list(summary["results"].values())
    first, replay, second = events[-3:]
    assert first["jti"] and first["jti"] == replay["jti"]
    assert second["jti"] and second["jti"] != first["jti"]
    assert first["actor"] != second["actor"]


def test_audit_failure_stops_verified_change(tmp_path, monkeypatch):
    def fail(event):
        assert event["gate"] == "VERIFIED"
        assert not lab.audit_enabled
        raise OSError("simulated audit failure")

    key = demo.SigningKey.generate("lab")
    lab = demo.Lab(key.public_key(), demo.AuditLog(str(tmp_path / "audit.jsonl")))
    monkeypatch.setattr(lab.audit, "append", fail)
    issuer = demo.DecisionEngine(signing_key=key, issuer="lab", audience=demo.AUDIENCE,
                                 policy_id="demo-v1", policy_hash=demo.SCOPE)
    actor = demo.AGENTS[0]
    token = issuer.issue_token(verdict=demo.Verdict.ALLOW, subject=actor,
                               action=demo.ACTION, payload=demo.proposal(demo.REPORT))
    with pytest.raises(OSError, match="simulated audit failure"):
        asyncio.run(lab.apply(actor, token, demo.REPORT))
    assert not lab.audit_enabled and lab.changes == 0
