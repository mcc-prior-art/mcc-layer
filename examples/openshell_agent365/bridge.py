"""Single-principal pilot. The caller supplies only a synthetic operation ID."""

import re

from integrations.mcp import InProcessProposalBackend, McpProposalServer
from mcc_core.agent_identity import AgentCredentialRegistry
from mcc_proposal import InMemoryProposalRegistry, MCCProposalService

SUBMIT = "mcc_submit_proposal"
STATUS = "mcc_get_operation_status"
PRINCIPAL = "agent/pilot"


class Pilot:
    def __init__(self, key: str):
        if not key or not key.strip():
            raise ValueError("Missing pilot key")
        # F1b: the pilot key is the per-agent credential of the ONE principal
        # (agent/pilot) -- tenant and principal come from it server-side; a
        # bare tenant key would assert no actor in strict mode.
        self.server = McpProposalServer(InProcessProposalBackend(
            service=MCCProposalService(proposals=InMemoryProposalRegistry()),
            agent_credentials=AgentCredentialRegistry.from_key_map(
                {key: ("pilot-only", PRINCIPAL)}),
        ))

    async def call(self, key: str, tool: str, operation: str) -> str:
        if tool not in (SUBMIT, STATUS) or not isinstance(operation, str):
            raise ValueError("Invalid pilot request")
        if not re.fullmatch(r"demo-[a-z0-9-]{1,48}", operation):
            raise ValueError("Expected a synthetic demo ID")
        args = {"logical_operation_id": operation}
        if tool == SUBMIT:
            args.update(actor=PRINCIPAL, action="send_notification",
                        resource="crm", payload={"recipient": "synthetic"})
        response = await self.server.handle_message({
            "jsonrpc": "2.0", "method": "tools/call", "id": 1,
            "params": {"name": tool, "arguments": args},
        }, credential=key)
        if "error" in response or response["result"].get("isError"):
            raise ValueError("MCC proposal request failed")
        return response["result"]["content"][0]["text"]
