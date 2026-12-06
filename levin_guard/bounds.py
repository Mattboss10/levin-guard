"""Upper bounds on every whole-number field at every step, before any solver runs.

Bounds come from the policy alone: initial values, argument ranges, field maximums, and caps
that a tool's own rule puts on the value it writes (a rule saying `spent + amount <= 100` caps
`spent` after that call at 100). The prover sizes each step's bit-vectors to these bounds:
fewer bits, smaller formulas, much faster solving. Bounds only ever over-approximate the
values an allowed call can produce, so a smaller formula asks exactly the same question.
"""

import json
from collections.abc import Mapping, Sequence
from typing import Any

from levin_guard.policy import Policy

Bounds = dict[str, int]


def _key(expr: Any) -> str:
    return json.dumps(expr, sort_keys=True)


def upper(expr: Sequence[Any], bounds: Mapping[str, int], args: Mapping[str, int]) -> int:
    op = expr[0]
    if op == "const":
        return int(expr[1])
    if op == "state":
        return bounds[expr[1]]
    if op == "arg":
        return args[expr[1]]
    if op == "add":
        return upper(expr[1], bounds, args) + upper(expr[2], bounds, args)
    raise ValueError(f"unknown expression {op!r}")


def conjuncts(cond: Sequence[Any]) -> list[Sequence[Any]]:
    if cond[0] == "and":
        return [c for part in cond[1:] for c in conjuncts(part)]
    return [cond]


def caps(cond: Sequence[Any]) -> dict[str, int]:
    """Expressions the condition bounds from above by a constant: ["le", E, ["const", c]]."""
    out: dict[str, int] = {}
    for c in conjuncts(cond):
        if c[0] == "le" and c[2][0] == "const":
            key = _key(c[1])
            out[key] = min(out.get(key, c[2][1]), int(c[2][1]))
    return out


def initial_bounds(policy: Policy, start: str) -> Bounds:
    ints = {n: s for n, s in policy["fields"].items() if s["kind"] == "int"}
    if start == "initial":
        return {n: int(policy["initial"][n]) for n in ints}
    found = {n: s["max"] for n, s in ints.items()}
    for cond in policy.get("invariants", []):
        for key, cap in caps(cond).items():
            expr = json.loads(key)
            if expr[0] == "state" and expr[1] in found:
                found[expr[1]] = min(found[expr[1]], cap)
    return found


def next_bounds(policy: Policy, bounds: Bounds) -> Bounds:
    out = dict(bounds)
    for spec in policy["tools"].values():
        args = spec.get("args", {})
        limit = caps(spec.get("allow", ["true"]))
        for target, value in spec.get("effects", {}).items():
            field = policy["fields"][target]
            if field["kind"] != "int":
                continue
            reach = min(field["max"], upper(value, bounds, args), limit.get(_key(value), field["max"]))
            out[target] = max(out[target], reach)
    return out
