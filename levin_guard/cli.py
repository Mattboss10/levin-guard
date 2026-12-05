"""levin-guard: check a policy, replay receipts, or put the gate in front of an MCP server.

levin-guard check POLICY.json [--steps 8] [--proofs DIR]
    Could any sequence of calls the rules allow break a goal? Exit 0: proved for any
    number of calls (or up to --steps); 1: a hole, with the calls that break the goal;
    2: no answer or a broken policy. Every answer is checked before it is printed.
levin-guard replay POLICY.json RECEIPTS.jsonl
    Recheck every decision in a receipt file. Exit 0 if all replay, 1 if not.
levin-guard proxy POLICY.json [--receipts FILE] -- COMMAND [ARGS...]
    Serve an MCP server on stdin/stdout that forwards to the MCP server started by
    COMMAND, through the gate.
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from levin_guard.policy import PolicyError, read_receipts, replay, validate


def load_policy(path: Path) -> dict[str, Any]:
    policy = json.loads(path.read_text())
    validate(policy)
    return policy


def _check(args: argparse.Namespace) -> int:
    from levin_guard.prover import analyse, encode

    policy = load_policy(args.policy)
    report = analyse(policy, args.steps)
    verdict = report["verdict"]
    print(f"{policy['name']}: {verdict}")
    for check in report.get("checks", []) + ([report["induction"]] if "induction" in report else []):
        what = "proof checked by cake_lpr" if check.outcome == "unsat" else "model checked"
        print(
            f"  {check.outcome:6} {what if check.checked else 'NOT CHECKED: ' + check.reason}"
            f"  ({check.variables} variables, {check.solve_seconds + check.check_seconds:.2f} s)"
        )
    if "counterexample" in report:
        print("  calls that break a goal:")
        for tool, call_args in report["counterexample"]:
            print(f"    {tool} {json.dumps(call_args)}")
        print(f"  replayed through the gate: {report['replay']}")
    if args.proofs is not None and verdict.startswith("proved"):
        args.proofs.mkdir(parents=True, exist_ok=True)
        from levin_guard.core.dimacs import serialize_cnf

        # The formulas, so anyone can re-run a solver and the checker on them.
        for k in range(1, args.steps + 1):
            (args.proofs / f"bounded-{k}.cnf").write_bytes(serialize_cnf(encode(policy, k).cnf))
        (args.proofs / "induction.cnf").write_bytes(serialize_cnf(encode(policy, 1, start="invariant").cnf))
    if verdict.startswith("proved"):
        return 0
    return 1 if verdict == "hole found" else 2


def _replay(args: argparse.Namespace) -> int:
    ok, why = replay(load_policy(args.policy), read_receipts(args.receipts))
    print(why)
    return 0 if ok else 1


def _proxy(args: argparse.Namespace) -> int:
    import anyio
    from mcp import StdioServerParameters

    from levin_guard.proxy import run_stdio

    if not args.command:
        print("levin-guard proxy: give the MCP server's command after --", file=sys.stderr)
        return 2
    # The host started the proxy with the environment meant for the real server: pass it on
    # (the SDK would otherwise give the server only a minimal environment).
    upstream = StdioServerParameters(command=args.command[0], args=args.command[1:], env=dict(os.environ))
    anyio.run(run_stdio, load_policy(args.policy), upstream, args.receipts)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="levin-guard", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command_name", required=True)
    c = sub.add_parser("check", help="prove a policy's goals, or show the calls that break one")
    c.add_argument("policy", type=Path)
    c.add_argument("--steps", type=int, default=8, help="longest sequence checked before induction")
    c.add_argument("--proofs", type=Path, help="write the checked formulas here")
    c.set_defaults(run=_check)
    r = sub.add_parser("replay", help="recheck every decision in a receipt file")
    r.add_argument("policy", type=Path)
    r.add_argument("receipts", type=Path)
    r.set_defaults(run=_replay)
    p = sub.add_parser("proxy", help="serve the gate in front of an MCP server (stdio)")
    p.add_argument("policy", type=Path)
    p.add_argument("--receipts", type=Path, help="append each receipt to this file")
    p.set_defaults(run=_proxy)
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:  # proxy: everything after -- is the MCP server's command
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1 :]
    args = parser.parse_args(argv)
    args.command = command
    try:
        return int(args.run(args))
    except (PolicyError, json.JSONDecodeError, FileNotFoundError) as e:
        print(f"levin-guard: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
