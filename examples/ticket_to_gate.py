"""One offline synthetic finding, two simulated agents, one in-memory change."""

import asyncio
import json
import secrets
import tempfile
from pathlib import Path

from examples import remediation_pilot as pilot
from integrations.armadin_red.adapter import PRINCIPAL, import_tickets, prepare
from mcc_core.agent_identity import AgentCredentialRegistry
from mcc_core.profiles import ProfileRegistry
from mcc_proposal import (
    InMemoryProposalRegistry, InProcessProposalBackend, MCCProposalService,
    compute_proposal_binding,
)

FIXTURES = Path(__file__).resolve().parents[1] / "integrations" / "armadin_red"


def checked_report(request, receipt):
    payload = request["payload"]
    binding = compute_proposal_binding(
        action=request["action"], resource=request["resource"], payload=payload,
        profiles=ProfileRegistry.default_pilot(),
    )
    if receipt != {"logical_operation_id": request["logical_operation_id"],
                   "proposal_binding": binding, "status": "PROPOSED"}:
        raise ValueError("Unexpected proposal receipt")
    if (request["actor"] != PRINCIPAL
            or request["action"] != "review_remediation"
            or payload != {"finding_id": pilot.REPORT["finding"], "recommendation": pilot.ACTION}
            or request["resource"] != pilot.REPORT["asset"]):
        raise ValueError("Outside the fixed lab scenario")
    return {"finding": payload["finding_id"], "asset": request["resource"],
            "condition": "audit_off"}


def run(directory, raw):
    mapping = (FIXTURES / "mapping.json").read_bytes()
    request, = prepare(raw, mapping)
    credential = secrets.token_hex(32)
    backend = InProcessProposalBackend(
        service=MCCProposalService(proposals=InMemoryProposalRegistry()),
        agent_credentials=AgentCredentialRegistry.from_key_map({credential: ("lab", PRINCIPAL)}),
    )
    receipt, = asyncio.run(import_tickets(raw, mapping, backend=backend, credential=credential))
    report = checked_report(request, receipt)
    summary = pilot.run(directory, report=report)
    events = [json.loads(line) for line in (Path(directory) / "audit.jsonl").read_text().splitlines()]
    outcomes = summary["results"]
    if (not summary["audit_valid"] or summary["changes"] != 1
            or [event["gate"] for event in events] != list(outcomes.values())
            or outcomes["no_permission"] != "NO_TOKEN"
            or outcomes["approved"] != "VERIFIED"
            or outcomes["replay"] != "NONCE_REJECTED"
            or outcomes["second_agent"] != "ALREADY_ENABLED"
            or sum(reason == "VERIFIED" for reason in outcomes.values()) != 1):
        raise RuntimeError("Unexpected gate or audit outcome")
    return {"synthetic": True, "rows": len(json.loads(raw)), "review": receipt,
            "report": report, "audit_events": len(events), **summary}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(run(directory, (FIXTURES / "example.json").read_bytes()), indent=2))
