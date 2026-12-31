"""Synthetic defensive ticket inputs only. No vendor connection."""

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI

from examples._demo_server import DemoServer, free_port
from gateway.proposal_api import mount_proposal_routes
from integrations.armadin_red.adapter import MAX_BYTES, PRINCIPAL, import_tickets, prepare
from mcc_core.agent_identity import AgentCredentialRegistry
from mcc_proposal import (HttpProposalBackend, InMemoryProposalRegistry, InProcessProposalBackend,
                          MCCProposalService, ProposalBackendError)

ROOT = Path(__file__).resolve().parents[1] / "integrations" / "armadin_red"
MAPPING = (ROOT / "mapping.json").read_bytes()
SAMPLE = (ROOT / "example.json").read_bytes()


def submit(backend, raw=SAMPLE, mapping=MAPPING, credential="test-a"):
    return asyncio.run(import_tickets(raw, mapping, backend=backend, credential=credential))


def credentials(**keys):
    return AgentCredentialRegistry.from_key_map(
        {key.replace("_", "-"): value for key, value in keys.items()})


def encode(value):
    return json.dumps(value).encode()


def test_only_mapped_content_crosses_boundary():
    row = json.loads(SAMPLE)[0]
    row.update(actor="admin", tenant_id="other", decision_token="ignore", execute=True)
    row["ticket"]["command"] = "ignore"
    assert prepare(encode([row]), MAPPING) == prepare(SAMPLE, MAPPING)
    request, = prepare(SAMPLE, MAPPING)
    assert request["action"] == "review_remediation"
    assert request["actor"] == "agent/remediation-import"
    assert request["resource"] == "lab-01"
    assert request["payload"] == {"finding_id": "demo-01", "recommendation": "enable_audit"}


def test_operator_can_map_a_flat_export_without_code_changes():
    config = json.loads(MAPPING)
    config["fields"] = {"finding_id": "ID", "asset": "System", "recommendation": "Code"}
    export = [{"ID": "demo-01", "System": "demo-server", "Code": "audit_disabled"}]
    assert prepare(encode(export), encode(config)) == prepare(SAMPLE, MAPPING)


@pytest.mark.parametrize("bad", [b"[]", b"{}", b"[null]", b"[NaN]", b"\xff",
                                 b'[{"ticket":1,"ticket":2}]', b" " * (MAX_BYTES + 1),
                                 encode([json.loads(SAMPLE)[0]] * 501)])
def test_invalid_batch_has_no_side_effects(bad):
    backend = AsyncMock()
    with pytest.raises(ValueError):
        submit(backend, bad)
    backend.submit_proposal.assert_not_awaited()


@pytest.mark.parametrize("field,value", [("reference", "../x"), ("reference", 1),
                                         ("asset", "unlisted"), ("category", "unknown")])
def test_invalid_final_row_prevents_partial_submission(field, value):
    rows = json.loads(SAMPLE)
    rows[-1]["ticket"][field] = value
    backend = AsyncMock()
    with pytest.raises(ValueError):
        submit(backend, encode(rows))
    backend.submit_proposal.assert_not_awaited()


def test_same_id_cannot_change_asset_even_across_batches():
    config = json.loads(MAPPING)
    config["assets"]["other"] = "lab-02"
    rows = json.loads(SAMPLE)
    rows[-1]["ticket"]["asset"] = "other"
    with pytest.raises(ValueError, match="Conflicting"):
        prepare(encode(rows), encode(config))
    backend = InProcessProposalBackend(service=MCCProposalService(proposals=InMemoryProposalRegistry()),
                                       agent_credentials=credentials(test_a=("a", PRINCIPAL)))
    original = submit(backend)
    with pytest.raises(ProposalBackendError):
        submit(backend, encode([rows[-1]]), encode(config))
    assert submit(backend) == original


def test_no_success_on_mismatched_readback():
    backend = AsyncMock()
    request, = prepare(SAMPLE, MAPPING)
    receipt = dict(contract_version="v1", accepted=True, status="PROPOSED",
                   logical_operation_id=request["logical_operation_id"], proposal_binding="sha256:" + "1"*64)
    backend.submit_proposal.return_value = receipt
    backend.get_operation_status.return_value = dict(receipt, proposal_binding="sha256:" + "2"*64)
    with pytest.raises(ProposalBackendError, match="does not match"):
        submit(backend)


def test_loopback_gateway_idempotency_and_tenant_isolation(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    app = FastAPI()
    service = MCCProposalService(proposals=InMemoryProposalRegistry())
    mount_proposal_routes(app, service, tenants={"shared": "a"}, agent_credentials=credentials(
        test_a=("a", PRINCIPAL), test_b=("b", PRINCIPAL), test_c=("a", "agent/other")))
    port = free_port()
    with DemoServer(app, port):
        backend = HttpProposalBackend(base_url=f"http://127.0.0.1:{port}")
        for key, error in (("invalid", "401"), ("shared", "AGENT_IDENTITY_REQUIRED"),
                           ("test-c", "AGENT_PRINCIPAL_MISMATCH")):
            with pytest.raises(ProposalBackendError, match=error):
                submit(backend, credential=key)
        receipt, = submit(backend)
        assert receipt["status"] == "PROPOSED"
        assert submit(backend) == [receipt]
        other = asyncio.run(backend.get_operation_status(
            credential="test-b", logical_operation_id=receipt["logical_operation_id"]))
        assert other["status"] == "NOT_FOUND"
