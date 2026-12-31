"""Offline demo. The registry lasts for this invocation only."""

import argparse
import asyncio
import json
import secrets
from pathlib import Path

from mcc_core.agent_identity import AgentCredentialRegistry
from mcc_proposal import InMemoryProposalRegistry, InProcessProposalBackend, MCCProposalService
from mcc_proposal.transport import ProposalBackendError
from .adapter import MAX_BYTES, PRINCIPAL, import_tickets, prepare

HERE = Path(__file__).parent


def read(path):
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=HERE / "example.json")
    parser.add_argument("--mapping", type=Path, default=HERE / "mapping.json")
    parser.add_argument("--preview", action="store_true", help="Print MCC proposal requests only")
    args = parser.parse_args()
    try:
        raw, mapping = read(args.input), read(args.mapping)
        if args.preview:
            result = prepare(raw, mapping)
        else:
            credential = secrets.token_hex(32)
            backend = InProcessProposalBackend(
                service=MCCProposalService(proposals=InMemoryProposalRegistry()),
                agent_credentials=AgentCredentialRegistry.from_key_map(
                    {credential: ("demo", PRINCIPAL)}))
            result = asyncio.run(import_tickets(raw, mapping, backend=backend, credential=credential))
    except (ValueError, OSError, ProposalBackendError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
