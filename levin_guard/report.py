"""A prover report as plain-language lines: the verdict, the calls and the goal they break, or
the goals proved. Per-proof solver lines only with `verbose`; a proof that was not checked is
always shown."""

import json
from typing import Any


def describe(report: dict[str, Any], verbose: bool = False) -> list[str]:
    verdict = report["verdict"]
    lines = [f"{report['policy']}: {verdict}"]
    checks = report.get("checks", []) + ([report["induction"]] if "induction" in report else [])
    for check in checks:
        if verbose:
            what = "proof checked by cake_lpr" if check.outcome == "unsat" else "model checked"
            lines.append(
                f"  {check.outcome:6} {what if check.checked else 'NOT CHECKED: ' + check.reason}"
                f"  ({check.variables} variables, {check.solve_seconds + check.check_seconds:.2f} s)"
            )
        elif not check.checked:
            lines.append(f"  NOT CHECKED: {check.reason}")
    if "counterexample" in report:
        replay = report["replay"]
        goals = ", ".join(replay.get("broken_goals") or []) or "a goal"
        lines.append("  Each of these calls is allowed by the rules, yet together they break a goal:")
        for number, (tool, args) in enumerate(report["readable"], 1):
            mark = f"   <- breaks: {goals}" if number == replay.get("broken_after_call") else ""
            lines.append(f"    {number}. {tool} {json.dumps(args)}{mark}")
        if replay["confirmed"]:
            lines.append("  Replayed through the gate: confirmed.")
            blocked = replay.get("gate_blocks_call")
            if blocked:
                lines.append(
                    f"  The gate's own goal check would refuse call {blocked}, but the rules alone allow it. "
                    "Fix the rules."
                )
        else:
            lines.append(f"  Replay did not confirm it: {replay.get('why', 'unknown reason')}")
    elif verdict.startswith("proved"):
        goals = report.get("goals", [])
        if goals:
            lines.append(f"  {'Goal' if len(goals) == 1 else 'Goals'}: {'; '.join(goals)}")
        if checks and all(c.checked for c in checks):
            lines.append(f"  {len(checks)} proofs, each checked by cake_lpr, a formally verified checker.")
    return lines
