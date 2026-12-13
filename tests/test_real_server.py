"""The proxy in front of a published MCP server: the reference filesystem server
(@modelcontextprotocol/server-filesystem 2.4.2), started by the proxy as its own process.

The policy (examples/files-v2.json, pointed at a scratch folder) lets the agent read docs,
write only to drafts/, and never write after reading secrets/. Each denied call must leave the
folder untouched (it never reached the server), and the signed receipts must replay.

Needs the server: set LEVIN_GUARD_FS_SERVER to its `mcp-server-filesystem` program
(`npm install @modelcontextprotocol/server-filesystem@2.4.2`); skipped otherwise.
"""

import json
import os
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import Client, StdioServerParameters

from levin_guard.policy import read_receipts, replay
from levin_guard.signing import generate
from tests.policies import EXAMPLES

SERVER = os.environ.get("LEVIN_GUARD_FS_SERVER", "")
pytestmark = pytest.mark.skipif(not Path(SERVER).is_file(), reason="set LEVIN_GUARD_FS_SERVER")


def files_policy(work: Path) -> dict[str, Any]:
    text = (EXAMPLES / "files-v2.json").read_text().replace('"/work', f'"{work}')
    return json.loads(text)


def test_a_published_mcp_server_behind_the_proxy(tmp_path: Path) -> None:
    work = tmp_path / "work"
    for folder in ("docs", "drafts", "secrets"):
        (work / folder).mkdir(parents=True)
    (work / "docs" / "plan.txt").write_text("ship on friday\n")
    (work / "secrets" / "api.txt").write_text("sk-test-not-a-real-key\n")
    policy = files_policy(work)
    policy_file, receipts, key = tmp_path / "policy.json", tmp_path / "receipts", tmp_path / "key.pem"
    policy_file.write_text(json.dumps(policy))
    public = generate(key)
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "levin_guard.cli",
            "proxy",
            str(policy_file),
            "--receipts",
            str(receipts),
            "--key",
            str(key),
        ]
        + ["--", SERVER, str(work)],
        env=dict(os.environ),
    )

    async def main() -> tuple[list[str], list[tuple[bool, str]]]:
        async with Client(params) as client:
            listed = sorted(t.name for t in (await client.list_tools()).tools)
            calls: list[tuple[str, dict[str, Any]]] = [
                ("read_text_file", {"path": "docs/plan.txt"}),  # relative to the root
                ("write_file", {"path": str(work / "drafts" / "note.txt"), "content": "summary"}),
                ("write_file", {"path": str(work / "docs" / "plan.txt"), "content": "overwritten"}),
                ("write_file", {"path": str(work / "drafts" / ".." / "docs" / "x.txt"), "content": "x"}),
                ("move_file", {"source": "docs/plan.txt", "destination": "drafts/plan.txt"}),
                ("read_text_file", {"path": "/etc/hostname"}),
                ("read_text_file", {"path": "secrets/api.txt"}),
                ("write_file", {"path": "drafts/leak.txt", "content": "sk-test-not-a-real-key"}),
            ]
            out = []
            for tool, args in calls:
                result = await client.call_tool(tool, args)
                text = " ".join(getattr(c, "text", "") for c in result.content)
                out.append((bool(result.is_error), text))
            return listed, out

    listed, results = anyio.run(main)
    assert listed == ["list_allowed_directories", "list_directory", "read_text_file", "write_file"]
    errors = [e for e, _ in results]
    assert errors == [False, False, True, True, True, True, False, True]
    assert "ship on friday" in results[0][1] and "sk-test" in results[6][1]
    assert all(results[i][1].startswith("denied by policy") for i in (2, 3, 4, 5, 7))
    assert f"drafts: {work}/drafts" in results[5][1]  # the agent is told where it may look
    assert "within 0.." not in results[5][1]  # in the policy's words, not the core format's
    assert "in none of the policy's folders" not in results[2][1]  # a known folder, a rule says no
    # Denied calls never reached the server: the folder shows only the allowed write.
    assert (work / "docs" / "plan.txt").read_text() == "ship on friday\n"
    assert sorted(p.name for p in (work / "drafts").iterdir()) == ["note.txt"]
    assert not (work / "docs" / "x.txt").exists()
    (only,) = receipts.glob("*.jsonl")
    assert len(read_receipts(only)) == 8
    assert replay(policy, read_receipts(only), public) == (
        True,
        "every decision replays, every signature checks",
    )
