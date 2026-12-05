"""End to end, as an MCP host runs it: the host starts `levin-guard proxy ... -- python
bank_server.py` as a process and talks MCP over stdio; the proxy starts the bank server as
its own process. Only allowed transfers reach the bank, and the receipts replay."""

import os
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

from levin_guard.policy import read_receipts, replay
from levin_guard.signing import generate
from tests.policies import EXAMPLES, MONEY_V2

HERE = Path(__file__).resolve().parent


def test_the_proxy_runs_as_a_process_in_front_of_a_real_server(tmp_path: Path) -> None:
    ledger, receipts, key = tmp_path / "ledger.txt", tmp_path / "receipts", tmp_path / "key.pem"
    public = generate(key)
    env = {**os.environ, "BANK_LEDGER": str(ledger), "PYTHONPATH": str(HERE.parent)}
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "levin_guard.cli",
            "proxy",
            str(EXAMPLES / "payments-v2.json"),
            "--receipts",
            str(receipts),
            "--key",
            str(key),
            "--",
            sys.executable,
            str(HERE / "bank_server.py"),
        ],
        env=env,
    )

    async def main() -> list[bool]:
        async with Client(params) as client:
            results = [await client.call_tool("transfer_money", {"amount": a}) for a in (5, 5, 1)]
            return [bool(r.is_error) for r in results]

    errors = anyio.run(main)
    assert errors == [False, False, True]
    assert ledger.read_text().split() == ["5", "5"]
    (only,) = receipts.glob("*.jsonl")
    assert replay(MONEY_V2, read_receipts(only), public) == (
        True,
        "every decision replays, every signature checks",
    )
