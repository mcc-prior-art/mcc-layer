"""Optional Streamable HTTP pilot. Uses loopback and an ephemeral credential."""

import asyncio
import json
import secrets
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from examples._demo_server import DemoServer, free_port
from .tls_fixture import loopback_tls
from .bridge import Pilot, STATUS, SUBMIT


def build_app(key: str):
    pilot = Pilot(key)
    server = FastMCP("MCC proposal pilot", stateless_http=True, json_response=True)

    @server.tool(name=SUBMIT)
    async def submit(logical_operation_id: str) -> str:
        """Propose one fixed synthetic notification. No execution."""
        return await pilot.call(key, SUBMIT, logical_operation_id)

    @server.tool(name=STATUS)
    async def status(logical_operation_id: str) -> str:
        """Read the status of a pilot operation."""
        return await pilot.call(key, STATUS, logical_operation_id)

    app = server.streamable_http_app()

    async def authenticate(request, call_next):
        keys = request.headers.getlist("x-api-key")
        if len(keys) != 1 or not secrets.compare_digest(keys[0].encode(), key.encode()):
            return Response(status_code=401)
        if request.method != "POST" or request.url.path != "/mcp":
            return Response(status_code=405)
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=authenticate)
    return app


async def main():
    manifest = json.loads(Path(__file__).with_name("agent365.json").read_text())
    key = secrets.token_hex(32)
    port = free_port()
    url = f"https://127.0.0.1:{port}/mcp"
    with loopback_tls() as (identity, trust), DemoServer(build_app(key), port, ssl_certfile=identity):
        async with httpx.AsyncClient(trust_env=False, verify=trust) as http:
            assert (await http.post(url)).status_code == 401
            http.headers[manifest["apiKey"]["name"]] = key
            async with streamable_http_client(url, http_client=http, terminate_on_close=False) as streams:
                async with ClientSession(*streams[:2]) as client:
                    await client.initialize()
                    tools = (await client.list_tools()).tools
                    assert {t.name for t in tools} == {t["name"] for t in manifest["tools"]}
                    args = {"logical_operation_id": "demo-001"}
                    assert (await client.call_tool("execute", args)).isError
                    receipt = json.loads((await client.call_tool(SUBMIT, args)).content[0].text)
                    status = json.loads((await client.call_tool(STATUS, args)).content[0].text)
                    assert status["status"] == receipt["status"] == "PROPOSED"
                    assert status["proposal_binding"] == receipt["proposal_binding"]
    print("Verified TLS POST /mcp")
    print("MCC_RECEIPT " + json.dumps(receipt, sort_keys=True))
    print("Loopback MCP passed. Proposal recorded. No execution.")


if __name__ == "__main__":
    asyncio.run(main())
