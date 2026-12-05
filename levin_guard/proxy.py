"""The gate as an MCP proxy (MCP Python SDK 2.x).

Agents connect to the proxy instead of the real tool server. The proxy lists only the tools
the company's policy names, and checks every tools/call with the gate before forwarding it:
a denied call never reaches the real server, and the agent gets the gate's reason. Every
decision, allowed or not, is a receipt in the session's chain.

`gate_server` builds the proxy around an already-open client to the real server (one
upstream connection for the proxy's whole life); `run_stdio` serves it on stdin/stdout, the
way MCP hosts such as Claude Code start local servers.
"""

from pathlib import Path
from typing import Any

import mcp_types as types
from mcp import Client
from mcp.server.lowlevel.server import Server

from levin_guard.policy import Policy, Session


def gate_server(policy: Policy, upstream: Client, sink: Path | None = None) -> tuple[Server[Any], Session]:
    session = Session(policy, sink)

    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        listed = await upstream.list_tools()
        named = [tool for tool in listed.tools if tool.name in session.policy["tools"]]
        return types.ListToolsResult(tools=named)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        args = dict(params.arguments or {})
        decision = session.call(params.name, args)
        if not decision.allowed:
            text = f"denied by policy: {decision.reason}"
            return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)
        result = await upstream.call_tool(params.name, args)
        return types.CallToolResult(
            content=result.content, structured_content=result.structured_content, is_error=result.is_error
        )

    server: Server[Any] = Server(
        "levin-guard", title="Tools behind a policy gate", on_list_tools=list_tools, on_call_tool=call_tool
    )
    return server, session


async def run_stdio(policy: Policy, upstream: Any, sink: Path | None) -> None:
    """Serve the proxy on stdin/stdout in front of `upstream` (anything mcp.Client accepts:
    a URL, StdioServerParameters for a local command, or an in-process server)."""
    from mcp.server.stdio import stdio_server

    async with Client(upstream) as client:
        server, _ = gate_server(policy, client, sink)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
