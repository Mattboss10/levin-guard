"""The smallest MCP server there is, for measuring what the gate adds to one tool call."""

from mcp.server.mcpserver import MCPServer

server = MCPServer(name="ping")


@server.tool()
def ping() -> str:
    return "pong"


if __name__ == "__main__":
    server.run()
