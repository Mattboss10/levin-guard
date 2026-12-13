"""Check policy files in CI and report like a reviewer would.

  python -m levin_guard.ci [--steps 8] POLICY.json ...

For each policy: proved (for any number of calls, or up to --steps), a hole (with the calls
that break a goal, replayed through the gate), or an error. Writes a Markdown report to
$GITHUB_STEP_SUMMARY when set (the job's summary page) and one GitHub annotation per problem,
which shows on the pull request's changed files. Exit 0 only if every policy is proved.
Every answer is checked before it is reported: proofs by cake_lpr, holes by replay.
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from levin_guard.language import normalize
from levin_guard.policy import PolicyError, validate


def check_file(path: Path, steps: int) -> dict[str, Any]:
    from levin_guard.prover import analyse

    try:
        policy = json.loads(path.read_text())
        validate(normalize(policy))
    except (OSError, json.JSONDecodeError, PolicyError) as e:
        return {"path": str(path), "status": "error", "detail": str(e)}
    report = analyse(policy, steps)
    verdict = report["verdict"]
    checks = report.get("checks", []) + ([report["induction"]] if "induction" in report else [])
    entry: dict[str, Any] = {
        "path": str(path),
        "name": policy.get("name", path.stem),
        "verdict": verdict,
        "checks": len(checks),
        "all_checked": all(c.checked for c in checks),
    }
    if verdict.startswith("proved") and entry["all_checked"]:
        entry["status"] = "proved"
    elif verdict == "hole found":
        entry["status"] = "hole"
        entry["calls"] = report["readable"]
        entry["broken_after"] = report["replay"]["broken_after_call"]
        entry["goals"] = report["replay"].get("broken_goals") or []
    else:
        entry["status"] = "error"
        entry["detail"] = verdict
    return entry


def _calls_text(calls: list[tuple[str, dict[str, int]]]) -> str:
    return " -> ".join(f"{tool}({', '.join(f'{k}={v}' for k, v in args.items())})" for tool, args in calls)


def _goal_text(r: dict[str, Any]) -> str:
    goals = r.get("goals") or []
    return "the goal `" + "`, `".join(goals) + "`" if goals else "a goal"


def markdown(results: list[dict[str, Any]]) -> str:
    lines = ["## levin-guard policy check", "", "| policy | result |", "|---|---|"]
    for r in results:
        if r["status"] == "proved":
            result = f"proved: {r['verdict']} ({r['checks']} checks, every proof checked by cake_lpr)"
        elif r["status"] == "hole":
            result = (
                f"**hole**: `{_calls_text(r['calls'])}` breaks {_goal_text(r)} after call {r['broken_after']}"
            )
        else:
            result = f"**error**: {r['detail']}"
        lines.append(f"| `{r['path']}` | {result} |")
    holes = [r for r in results if r["status"] == "hole"]
    if holes:
        lines += [
            "",
            "Each hole was replayed through the gate: every call is allowed by the rules, and the "
            "goal breaks. Fix the rule (or the goal), then push again.",
        ]
    return "\n".join(lines) + "\n"


def annotations(results: list[dict[str, Any]]) -> list[str]:
    out = []
    for r in results:
        if r["status"] == "hole":
            goals = r.get("goals") or []
            broken = f" ({', '.join(goals)})" if goals else ""
            msg = f"A sequence of allowed calls breaks a goal{broken}: {_calls_text(r['calls'])}"
            out.append(f"::error file={r['path']},title=levin-guard: hole in {r.get('name', '')}::{msg}")
        elif r["status"] == "error":
            out.append(f"::error file={r['path']},title=levin-guard: not checked::{r['detail']}")
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m levin_guard.ci", description=__doc__.split("\n")[0])
    parser.add_argument("--steps", type=int, default=8)
    parser.add_argument("policies", nargs="*", type=Path)
    args = parser.parse_args(argv)
    if not args.policies:
        print("levin-guard: no policy files to check", file=sys.stderr)
        return 2
    results = [check_file(path, args.steps) for path in args.policies]
    report = markdown(results)
    print(report)
    for line in annotations(results):
        print(line)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            out.write(report)
    return 0 if all(r["status"] == "proved" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
