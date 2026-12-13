"""The gate as an MCP proxy (MCP Python SDK 2.x).

Agents connect to the proxy instead of the real tool server. The proxy lists only the tools
the company's policy names, and checks every tools/call with the gate before forwarding it:
a denied call never reaches the real server, and the agent gets the gate's reason.

Each agent session has its own state (one agent's spending never counts against another's)
and its own receipt chain, written to `<receipts>/<session>.jsonl` and signed with the
company's key when one is given. MCP 2026-07-28 is stateless (every request is its own
connection), so the agent session comes from the host: the `X-Agent-Session` HTTP header, or
`io.levin-guard/agentSession` in the request's `_meta`. A proxy started on stdio serves one
agent. Requests that name no session share one, the stricter choice: their calls all count
against the same limits.

`gate_server` builds the proxy around an already-open client to the real server (one upstream
connection for the proxy's whole life). `run_stdio` serves it on stdin/stdout, the way MCP
hosts such as Claude Code start local servers; `run_http` serves it over Streamable HTTP, for
several agents at once.
"""

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import mcp_types as types
from mcp import Client
from mcp.server.lowlevel.server import Server

from levin_guard.language import explain
from levin_guard.policy import Policy, Session


@dataclass
class Gate:
    """The sessions of one proxy, one per MCP connection."""

    policy: Policy
    receipts: Path | None = None
    signer: Any = None
    sessions: dict[str, Session] = field(default_factory=dict)

    def session_for(self, key: str) -> Session:
        if key not in self.sessions:
            sink = None
            if self.receipts is not None:
                self.receipts.mkdir(parents=True, exist_ok=True)
                sink = self.receipts / f"session-{len(self.sessions) + 1:04d}-{uuid.uuid4().hex[:8]}.jsonl"
            self.sessions[key] = Session(self.policy, sink, self.signer)
        return self.sessions[key]


META_KEY = "io.levin-guard/agentSession"


def agent_session(ctx: Any) -> str:
    """The agent session a request belongs to (module docstring)."""
    meta = getattr(ctx, "meta", None)
    extra = getattr(meta, "model_extra", None) or {}
    if isinstance(extra.get(META_KEY), str) and extra[META_KEY]:
        return "meta:" + extra[META_KEY][:200]
    request = getattr(ctx, "request", None)
    header = request.headers.get("x-agent-session") if request is not None else None
    if header:
        return "header:" + header[:200]
    return "shared"


def gate_server(
    policy: Policy, upstream: Client, receipts: Path | None = None, signer: Any = None
) -> tuple[Server[Any], Gate]:
    gate = Gate(policy, receipts, signer)

    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        listed = await upstream.list_tools()
        named = [tool for tool in listed.tools if tool.name in policy["tools"]]
        return types.ListToolsResult(tools=named)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        args = dict(params.arguments or {})
        decision = gate.session_for(agent_session(ctx)).call(params.name, args)
        if not decision.allowed:
            hint = explain(policy, params.name, args, decision.reason)
            if hint and decision.reason.startswith("argument ") and "must be within 0.." in decision.reason:
                # The core format's wording ("path must be within 0..2": a folder number); the hint
                # says the same in the policy's own words. The receipt keeps the exact reason.
                text = f"denied by policy: {hint}"
            else:
                text = f"denied by policy: {decision.reason}" + (f". {hint}" if hint else "")
            return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)
        result = await upstream.call_tool(params.name, args)
        return types.CallToolResult(
            content=result.content, structured_content=result.structured_content, is_error=result.is_error
        )

    server: Server[Any] = Server(
        "levin-guard", title="Tools behind a policy gate", on_list_tools=list_tools, on_call_tool=call_tool
    )
    return server, gate


async def run_stdio(policy: Policy, upstream: Any, receipts: Path | None, signer: Any = None) -> None:
    """Serve the proxy on stdin/stdout in front of `upstream` (anything mcp.Client accepts:
    a URL, StdioServerParameters for a local command, or an in-process server)."""
    from mcp.server.stdio import stdio_server

    async with Client(upstream) as client:
        server, _ = gate_server(policy, client, receipts, signer)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


async def run_http(
    policy: Policy, upstream: Any, receipts: Path | None, host: str, port: int, signer: Any = None
) -> None:
    """Serve the proxy over Streamable HTTP at http://HOST:PORT/mcp."""
    import uvicorn

    async with Client(upstream) as client:
        server, _ = gate_server(policy, client, receipts, signer)
        app = server.streamable_http_app(host=host)
        config = uvicorn.Config(app, host=host, port=port, log_level="warning")
        await uvicorn.Server(config).serve()
