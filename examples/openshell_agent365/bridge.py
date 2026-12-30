"""Single-principal pilot. The caller supplies only a synthetic operation ID."""

import re

from integrations.mcp import InProcessProposalBackend, McpProposalServer
from mcc_proposal import InMemoryProposalRegistry, MCCProposalService

SUBMIT = "mcc_submit_proposal"
STATUS = "mcc_get_operation_status"


class Pilot:
    def __init__(self, key: str):
        if not key or not key.strip():
            raise ValueError("Missing pilot key")
        self.server = McpProposalServer(InProcessProposalBackend(
            service=MCCProposalService(proposals=InMemoryProposalRegistry()),
            tenants={key: "pilot-only"},
        ))

    async def call(self, key: str, tool: str, operation: str) -> str:
        if tool not in (SUBMIT, STATUS) or not isinstance(operation, str):
            raise ValueError("Invalid pilot request")
        if not re.fullmatch(r"demo-[a-z0-9-]{1,48}", operation):
            raise ValueError("Expected a synthetic demo ID")
        args = {"logical_operation_id": operation}
        if tool == SUBMIT:
            args.update(actor="agent/pilot", action="send_notification",
                        resource="crm", payload={"recipient": "synthetic"})
        response = await self.server.handle_message({
            "jsonrpc": "2.0", "method": "tools/call", "id": 1,
            "params": {"name": tool, "arguments": args},
        }, credential=key)
        if "error" in response or response["result"].get("isError"):
            raise ValueError("MCC proposal request failed")
        return response["result"]["content"][0]["text"]
