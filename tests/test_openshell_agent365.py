"""Offline contract checks. No platform credentials, model, or execution path."""

import asyncio
import json
from pathlib import Path

import pytest
import yaml

from examples.openshell_agent365.bridge import STATUS, SUBMIT, Pilot
from integrations.mcp import TOOLS

ROOT = Path(__file__).resolve().parents[1] / "examples" / "openshell_agent365"


def test_agent365_registration_matches_mcc_ingress():
    registration = json.loads((ROOT / "agent365.json").read_text())
    assert registration["serverUrl"] == "https://mcc.example.invalid/mcp"
    assert registration["authType"] == "APIKey"
    assert registration["apiKey"] == {"location": "Header", "name": "X-API-Key"}
    assert [t["name"] for t in registration["tools"]] == [SUBMIT, STATUS]
    assert {t["name"] for t in TOOLS} == {SUBMIT, STATUS}


def test_sandbox_network_scope():
    policy = yaml.safe_load((ROOT / "openshell.yaml").read_text())
    assert policy["network_policies"] == {"mcc_pilot": {
        "binaries": [{"path": "/usr/bin/curl"}],
        "endpoints": [{
            "host": "mcc.example.invalid", "port": 443,
            "protocol": "rest", "enforcement": "enforce",
            "rules": [{"allow": {"method": "POST", "path": "/mcp"}}],
        }],
    }}


def test_proposal_and_status():
    pilot = Pilot("fixture")
    receipt, status = [
        json.loads(asyncio.run(pilot.call("fixture", tool, "demo-001")))
        for tool in (SUBMIT, STATUS)
    ]
    assert receipt["status"] == status["status"] == "PROPOSED"
    assert receipt["proposal_binding"] == status["proposal_binding"]


@pytest.mark.parametrize("key,tool,operation", [
    ("", SUBMIT, "demo-001"), ("wrong", SUBMIT, "demo-001"),
    ("wrong", STATUS, "demo-001"), ("fixture", "execute", "demo-001"),
    ("fixture", SUBMIT, ""), ("fixture", SUBMIT, {"actor": "other"}),
])
def test_invalid_requests(key, tool, operation):
    pilot = Pilot("fixture")
    with pytest.raises(ValueError):
        asyncio.run(pilot.call(key, tool, operation))
    status = asyncio.run(pilot.call("fixture", STATUS, "demo-001"))
    assert json.loads(status)["status"] == "NOT_FOUND"
