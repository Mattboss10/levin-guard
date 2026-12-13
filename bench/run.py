"""Numbers for levin-guard, measured on the machine you run this on.

  uv run python -m bench.run [--scaling] [--calls 500] [--write bench/results.md]

1. The loophole suite: each example family has a policy with a hole (examples/NAME-v1.json)
   and its fix (NAME-v2.json). Does `check` find the hole, prove the fix, and in how long?
2. Gate latency: what one tool call costs with the gate in front of the server, against
   calling the server directly (median and 95th percentile over --calls sequential calls on
   stdio): the gate alone, and the gate writing signed receipts.
3. With --scaling: how proof time grows with policy size (bench/budget.py, 4 to 32
   departments; every proof checked).

Sections 1 and 3 need the solver (levin-guard install-solvers); section 2 needs the MCP extra.
Claude Code in front of the reference filesystem server is a separate run:
bench/claude_code_demo.py (see bench/README.md).
"""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any

import anyio

from bench.budget import budget_policy

HERE = Path(__file__).resolve().parent
EXAMPLES = HERE.parent / "examples"
PING_POLICY: dict[str, Any] = {
    "name": "bench-ping",
    "fields": {"calls": {"kind": "int", "max": 1_000_000}},
    "initial": {"calls": 0},
    "tools": {
        "ping": {
            "labels": ["read"],
            "effects": {"calls": ["add", ["state", "calls"], ["const", 1]]},
        }
    },
    "invariants": [["le", ["state", "calls"], ["const", 1_000_000]]],
}


def _checks(report: dict[str, Any]) -> list[Any]:
    return report.get("checks", []) + ([report["induction"]] if "induction" in report else [])


def suite(repeat: int = 5) -> list[dict[str, Any]]:
    from levin_guard.prover import analyse

    rows = []
    for v1 in sorted(EXAMPLES.glob("*-v1.json")):
        family = v1.name.removesuffix("-v1.json")
        row: dict[str, Any] = {"family": family}
        for tag, path in (("v1", v1), ("v2", EXAMPLES / f"{family}-v2.json")):
            policy = json.loads(path.read_text())
            analyse(policy, 8)  # warm-up: imports, tool lookup
            times, report = [], {}
            for _ in range(repeat):
                started = time.perf_counter()
                report = analyse(policy, 8)
                times.append(time.perf_counter() - started)
            row[tag] = {
                "verdict": report["verdict"],
                "seconds": statistics.median(times),
                "all_checked": all(c.checked for c in _checks(report)),
                "length": len(report.get("counterexample", [])),
                "confirmed": bool(report.get("replay", {}).get("confirmed")),
            }
        rows.append(row)
    return rows


def scaling(sizes: tuple[int, ...] = (4, 8, 16, 32)) -> list[dict[str, Any]]:
    from levin_guard.prover import analyse

    rows = []
    for n in sizes:
        started = time.perf_counter()
        report = analyse(budget_policy(n), 8)
        checks = _checks(report)
        rows.append(
            {
                "departments": n,
                "verdict": report["verdict"],
                "seconds": time.perf_counter() - started,
                "proofs": len(checks),
                "all_checked": all(c.checked for c in checks),
            }
        )
    return rows


async def _timed_calls(params: Any, calls: int, warmup: int) -> list[float]:
    from mcp import Client

    out: list[float] = []
    async with Client(params) as client:
        for _ in range(warmup):
            await client.call_tool("ping", {})
        for _ in range(calls):
            started = time.perf_counter()
            await client.call_tool("ping", {})
            out.append((time.perf_counter() - started) * 1000)
    return out


def latency(calls: int, warmup: int = 50) -> list[dict[str, Any]]:
    from mcp import StdioServerParameters

    from levin_guard.signing import generate

    work = Path(tempfile.mkdtemp(prefix="levin-guard-bench-"))
    policy = work / "policy.json"
    policy.write_text(json.dumps(PING_POLICY))
    key = work / "key.pem"
    generate(key)
    server = [sys.executable, str(HERE / "ping_server.py")]
    proxy = [sys.executable, "-m", "levin_guard.cli", "proxy", str(policy)]
    configs = {
        "direct, no gate": (server[0], server[1:]),
        "through the gate": (proxy[0], [*proxy[1:], "--", *server]),
        "gate, signed receipts": (
            proxy[0],
            [*proxy[1:], "--receipts", str(work / "receipts"), "--key", str(key), "--", *server],
        ),
    }
    rows = []
    for name, (command, args) in configs.items():
        params = StdioServerParameters(command=command, args=args, env=dict(os.environ))
        times = sorted(anyio.run(_timed_calls, params, calls, warmup))
        rows.append(
            {
                "path": name,
                "median": statistics.median(times),
                "p95": times[int(0.95 * (len(times) - 1))],
                "calls": len(times),
            }
        )
    return rows


def _git_head() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(HERE.parent), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def markdown(
    suite_rows: list[dict[str, Any]] | None,
    latency_rows: list[dict[str, Any]] | None,
    scaling_rows: list[dict[str, Any]] | None,
) -> str:
    lines = [
        "# levin-guard benchmark",
        "",
        f"Measured {datetime.now(UTC):%Y-%m-%d} on {platform.machine()}, {os.cpu_count()} CPUs, "
        f"Python {platform.python_version()}, levin-guard {version('levin-guard')} at commit "
        f"{_git_head()}. Reproduce: `uv run python -m bench.run --scaling --write bench/results.md`.",
        "",
    ]
    if suite_rows is not None:
        found = sum(r["v1"]["verdict"] == "hole found" and r["v1"]["confirmed"] for r in suite_rows)
        proved = sum(
            r["v2"]["verdict"] == "proved for any number of calls" and r["v2"]["all_checked"]
            for r in suite_rows
        )
        lines += [
            "## Does `check` find the hole and prove the fix?",
            "",
            f"{found} of {len(suite_rows)} policies with a hole: hole found and replayed through the gate. "
            f"{proved} of {len(suite_rows)} fixed policies: proved for any number of calls, every proof "
            "checked. Median of 5 runs, seconds, whole `check` including the proof checker. The policies "
            "were written by the authors with a known hole each, so this shows the prover finds "
            "them, not how often real policies have holes.",
            "",
            "| policy family | hole | calls to break a goal | seconds | fix | seconds |",
            "|---|---|---|---|---|---|",
        ]
        for r in suite_rows:
            lines.append(
                f"| {r['family']} | {r['v1']['verdict']} | {r['v1']['length']} | {r['v1']['seconds']:.2f} "
                f"| {r['v2']['verdict']} | {r['v2']['seconds']:.2f} |"
            )
        lines.append("")
    if latency_rows is not None:
        base = latency_rows[0]["median"]
        lines += [
            "## What the gate adds to one tool call",
            "",
            f"{latency_rows[0]['calls']} sequential calls of a tool that does nothing, over stdio, after "
            "50 warm-up calls. Milliseconds per call. The gate is a separate process between the client "
            "and the server, so each call crosses it once each way.",
            "",
            "| path | median | 95th percentile | median added |",
            "|---|---|---|---|",
        ]
        for r in latency_rows:
            added = "" if r is latency_rows[0] else f"+{r['median'] - base:.2f}"
            lines.append(f"| {r['path']} | {r['median']:.2f} | {r['p95']:.2f} | {added} |")
        lines.append("")
    if scaling_rows is not None:
        lines += [
            "## How proof time grows with policy size",
            "",
            "The budget family (bench/budget.py): N departments, each limited per payment and per day, "
            "with a company-wide total that must hold. Whole `check`, every proof checked, seconds.",
            "",
            "| departments | result | seconds |",
            "|---|---|---|",
        ]
        for r in scaling_rows:
            lines.append(f"| {r['departments']} | {r['verdict']} | {r['seconds']:.1f} |")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m bench.run", description=__doc__.split("\n")[0])
    parser.add_argument("--calls", type=int, default=500, help="sequential calls per latency path")
    parser.add_argument("--scaling", action="store_true", help="also time the budget family (about a minute)")
    parser.add_argument("--write", type=Path, help="write the report to this file")
    args = parser.parse_args(argv)
    from levin_guard.demo import _solvers_ready

    suite_rows = scaling_rows = None
    if _solvers_ready():
        suite_rows = suite()
        scaling_rows = scaling() if args.scaling else None
    else:
        print(
            "solver not installed: skipping the suite and scaling (run `levin-guard install-solvers`)",
            file=sys.stderr,
        )
    try:
        latency_rows: list[dict[str, Any]] | None = latency(args.calls)
    except ImportError:
        print('MCP extra not installed: skipping latency (pip install "levin-guard[mcp]")', file=sys.stderr)
        latency_rows = None
    report = markdown(suite_rows, latency_rows, scaling_rows)
    print(report)
    if args.write is not None:
        args.write.write_text(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
