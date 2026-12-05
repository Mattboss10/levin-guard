"""Over HTTP, several agents share one proxy, and each (named by its X-Agent-Session
header) is its own session: two agents may each move $10,000 today, but neither may go past
its own limit."""

import socket
import threading
from pathlib import Path

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.mcpserver import MCPServer

from levin_guard.policy import read_receipts, replay
from levin_guard.proxy import run_http
from tests.policies import MONEY_V2


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_each_agent_is_its_own_session_over_http(tmp_path: Path) -> None:
    bank = MCPServer(name="bank")
    ledger: list[int] = []

    @bank.tool()
    def transfer_money(amount: int) -> str:
        ledger.append(amount)
        return f"sent {amount}"

    port, receipts = free_port(), tmp_path / "receipts"
    thread = threading.Thread(
        target=lambda: anyio.run(run_http, MONEY_V2, bank, receipts, "127.0.0.1", port), daemon=True
    )
    thread.start()
    url = f"http://127.0.0.1:{port}/mcp"

    async def agent(name: str, amounts: list[int]) -> list[bool]:
        headers = {"X-Agent-Session": name}
        async with Client(
            streamable_http_client(url, http_client=httpx2.AsyncClient(headers=headers))
        ) as client:
            return [bool((await client.call_tool("transfer_money", {"amount": a})).is_error) for a in amounts]

    async def main() -> list[list[bool]]:
        for _ in range(100):  # wait for the server to listen
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                await anyio.sleep(0.05)
        return [await agent("agent-a", [5, 5, 1]), await agent("agent-b", [5, 5, 1])]

    first, second = anyio.run(main)
    assert first == [False, False, True]
    assert second == [False, False, True]  # the second agent starts from zero
    assert ledger == [5, 5, 5, 5]
    files = sorted(receipts.glob("*.jsonl"))
    assert len(files) == 2
    assert all(replay(MONEY_V2, read_receipts(f))[0] for f in files)
