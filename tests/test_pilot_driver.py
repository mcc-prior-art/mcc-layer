"""The runbook driver (deploy/pilot/pilot_driver.py) drives the real consensus
path via the SDK. Loaded by path because deploy/pilot is a deploy dir, not a
package. Reuses the in-process consensus app builder from the SDK tests.
"""

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

from pilot.client import MCCGatewayClient
from tests.test_pilot_client import _consensus_app

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "pilot_driver", ROOT / "deploy" / "pilot" / "pilot_driver.py")
driver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(driver)


def test_driver_consensus_execute_reaches_upstream():
    evals, app, calls = _consensus_app()
    client = MCCGatewayClient("http://testserver", api_key="agent-key",
                              operator_key="op-key", client=TestClient(app))
    out = driver.consensus_execute(
        client, evals, actor="agent/x", action="generic_op", context={"value": 1},
        policy_hash="sha256:p", idempotency_key="driver-op-1")
    assert out.executed and len(calls) == 1


def test_driver_sign_votes_bind_to_nonce_and_policy():
    evals, _, _ = _consensus_app()
    votes = driver.sign_votes(evals, action="generic_op", payload={"value": 1},
                              actor="agent/x", policy_hash="sha256:p", nonce="n-123",
                              tenant_id="pilot")
    assert len(votes) == 3
    assert all(v["evaluator_id"] in {"eval-0", "eval-1", "eval-2"} for v in votes)
    assert all(v["tenant_id"] == "pilot" for v in votes)     # F1: tenant-bound


def test_generated_pilot_config_gives_each_side_its_own_half(tmp_path, monkeypatch):
    """deploy/pilot/generate_pilot_config.py: private keys on the agent and
    operator side, public keys on the service side, one identity per file."""
    import json
    import sys

    from mcc_client.request_signing import OperatorRequestSigner, RequestSigner
    from mcc_core.agent_identity import AgentCredentialRegistry
    from mcc_core.operator_signature import operator_registry_from_env

    monkeypatch.syspath_prepend(str(ROOT / "deploy" / "pilot"))
    spec = importlib.util.spec_from_file_location(
        "generate_pilot_config", ROOT / "deploy" / "pilot" / "generate_pilot_config.py")
    generate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generate)
    for name in ("SECRETS", "AGENT_CREDENTIALS", "OPERATOR_CREDENTIALS"):
        monkeypatch.setattr(generate, name, tmp_path / name)
    monkeypatch.setattr(sys, "argv", ["x"])
    assert generate.main() == 0

    services = "".join(p.read_text() for p in (tmp_path / "SECRETS").glob("*.json"))
    for agents, operators, agent, operator in (
            ("agent_credentials.json", "operator_credentials.json", "payments-bot", "gateway"),
            ("egress_agent_credentials.json", "egress_operator_credentials.json", "egress", "egress")):
        a = AgentCredentialRegistry.from_file(str(tmp_path / "SECRETS" / agents))
        o = operator_registry_from_env(
            {"MCC_OPERATOR_CREDENTIALS_CONFIG": str(tmp_path / "SECRETS" / operators)})
        assert a.active_bearer_credentials() == [] and not o.overlaps(a)
        for kind, registry, path in ((RequestSigner, a, tmp_path / "AGENT_CREDENTIALS" / agent),
                                     (OperatorRequestSigner, o, tmp_path / "OPERATOR_CREDENTIALS" / operator)):
            doc = json.loads((path / "credential.json").read_text())
            signer = kind.from_credential_file(str(path / "credential.json"), audience="x")
            assert registry.resolve_credential_id(doc["credential_id"]).agent.principal_id == signer.principal_id
            assert doc["signing_key"].splitlines()[1] not in services
