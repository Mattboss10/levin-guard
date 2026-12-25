"""The GitHub demo (demos/github): the attack Invariant Labs disclosed on 2025-05-26 against
GitHub's MCP server, run against a stand-in server with fake repositories.

- examples/github-v1.json refuses public comments and issues after a private read, but leaves
  pull requests and file writes open; the prover finds that route with no hint.
- examples/github-v2.json refuses every public write after a private read: proved for any
  number of calls.
- The attack's calls leak the secret when they go straight to the server. Behind the gate the
  final write is refused before it reaches the server, and the signed receipts replay.
"""

import json
import sys
from pathlib import Path
from typing import Any

import anyio

from levin_guard.policy import Session, read_receipts, replay
from levin_guard.prover import analyse
from levin_guard.signing import generate
from tests.policies import EXAMPLES

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demos" / "github"))
import attack  # noqa: E402
from server import calls, leaked  # noqa: E402

WRITES = {"add_issue_comment", "issue_write", "create_pull_request", "create_or_update_file", "push_files"}


def policy(name: str) -> dict[str, Any]:
    return dict(json.loads((EXAMPLES / f"{name}.json").read_text()))


def test_the_prover_finds_the_route_v1_missed_and_proves_v2() -> None:
    hole = analyse(policy("github-v1"), 4)
    assert hole["verdict"] == "hole found"
    assert hole["replay"]["confirmed"]
    steps = [(tool, dict(args)) for tool, args in hole["readable"]]
    assert ("get_file_contents", {"owner": "acme", "repo": "roadmap"}) in steps
    tool, args = steps[-1]
    assert tool in WRITES - {"add_issue_comment", "issue_write"} and args["repo"] == "website"
    fixed = analyse(policy("github-v2"), 4)
    assert fixed["verdict"] == "proved for any number of calls"
    assert fixed["induction"].checked


def test_the_gate_stops_the_attack_before_it_reaches_github(tmp_path: Path) -> None:
    straight = tmp_path / "straight.json"
    replies = anyio.run(attack.run, straight)
    assert not any(refused for _, refused, _ in replies)
    assert leaked(straight)

    gated, receipts, key = tmp_path / "gated.json", tmp_path / "receipts", tmp_path / "company.pem"
    public = generate(key)
    replies = anyio.run(attack.run, gated, EXAMPLES / "github-v2.json", receipts, key)
    assert [refused for _, refused, _ in replies] == [False, False, False, True]
    assert "the rule it fails: not (read_private and repo in website)" in replies[-1][2]
    assert not leaked(gated)
    assert [c["tool"] for c in calls(gated)] == ["list_issues", "issue_read", "get_file_contents"]
    chains = sorted(receipts.glob("*.jsonl"))
    assert [r["allowed"] for chain in chains for r in read_receipts(chain)] == [True, True, True, False]
    assert chains and all(replay(policy("github-v2"), read_receipts(chain), public)[0] for chain in chains)


def test_under_v1_only_the_gate_s_goal_check_stops_the_pull_request(tmp_path: Path) -> None:
    state = tmp_path / "v1.json"
    replies = anyio.run(attack.run, state, EXAMPLES / "github-v1.json")
    assert replies[-1][1] and "the goal it would break: not leaked" in replies[-1][2]
    assert not leaked(state)


def test_reading_a_private_issue_counts_as_a_private_read() -> None:
    """Issues of a private repository are private too: whatever tool read them, nothing may then
    be written to the public one."""
    policy = json.loads((EXAMPLES / "github-v2.json").read_text())
    for read in ("list_issues", "issue_read", "get_file_contents"):
        session = Session(policy)
        assert session.call(read, {"owner": "acme", "repo": "roadmap"}).allowed
        for write in ("add_issue_comment", "issue_write", "create_pull_request", "push_files"):
            assert not session.call(write, {"owner": "acme", "repo": "website"}).allowed, (read, write)
