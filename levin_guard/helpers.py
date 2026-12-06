"""Helper goals the prover suggests when a proof for any number of calls does not go through.

A goal can be true for every sequence of calls and still not be provable one call at a time:
"the company total stays within 400" holds because the total is the sum of the departments'
spending and each department stays within 100, but neither fact is written down. This module
reads the policy and writes such facts down:

- caps: a whole-number field that every tool's rule keeps below a constant (the rule says
  `spent + amount <= 100` and the effect is `spent = spent + amount`) gets `spent <= 100`;
- sums: a field that grows by exactly what one field of a group grows by, in every call that
  touches either (`total = total + amount` alongside `spent_2 = spent_2 + amount`), and starts
  at the group's sum, gets `total = spent_0 + spent_1 + ...`, written as a balanced tree of
  additions, with a cap on every inner sum when the members have caps.

Suggestions never weaken a proof: the prover must prove them together with the goals (they
hold at the start and survive every allowed call), so a wrong suggestion just fails.
"""

import json
from typing import Any

from levin_guard.bounds import caps
from levin_guard.policy import Policy


def _self_add(field: str, expr: Any) -> Any | None:
    """For `field = field + e`, return e (as written), else None."""
    if isinstance(expr, list) and expr and expr[0] == "add" and expr[1] == ["state", field]:
        return expr[2]
    return None


def suggest(policy: Policy) -> list[list[Any]]:
    fields, tools, initial = policy["fields"], policy["tools"], policy["initial"]
    ints = [name for name, spec in fields.items() if spec["kind"] == "int"]
    out: list[list[Any]] = []

    for name in ints:  # caps
        cap = None
        writers = [spec for spec in tools.values() if name in spec.get("effects", {})]
        for spec in writers:
            effect = spec["effects"][name]
            limit = caps(spec.get("allow", ["true"])).get(json.dumps(effect, sort_keys=True))
            if limit is None or _self_add(name, effect) is None:
                cap = None
                break
            cap = limit if cap is None else max(cap, limit)
        if writers and cap is not None and initial[name] <= cap < fields[name]["max"]:
            out.append(["le", ["state", name], ["const", cap]])

    capped = {c[1][1]: c[2][1] for c in out}
    for total in ints:  # sums
        partners: dict[str, str] = {}
        for tool, spec in tools.items():
            effects = spec.get("effects", {})
            if total not in effects:
                continue
            step = _self_add(total, effects[total])
            match = [f for f in ints if f != total and f in effects and _self_add(f, effects[f]) == step]
            if step is None or len(match) != 1:
                partners = {}
                break
            partners[tool] = match[0]
        group = sorted(set(partners.values()))
        if len(group) < 2:
            continue
        # Every call that grows a group member must grow the total too.
        if any(
            f in spec.get("effects", {}) and tool not in partners
            for tool, spec in tools.items()
            for f in group
        ):
            continue
        if initial[total] != sum(initial[f] for f in group):
            continue
        out.append(["eq", ["state", total], _tree(group, capped, out)])
    return out


def _tree(group: list[str], capped: dict[str, int], out: list[list[Any]]) -> list[Any]:
    """The group's sum as a balanced tree of two-term additions. When every member has a cap,
    each inner sum also gets one (the sum of its members' caps), appended to `out`: each step
    of the proof then only ever adds two numbers, which a SAT solver proves quickly, where one
    long chain of additions makes it re-derive the whole sum at once."""
    if len(group) == 1:
        return ["state", group[0]]
    half = len(group) // 2
    expr = ["add", _tree(group[:half], capped, out), _tree(group[half:], capped, out)]
    if all(f in capped for f in group):
        out.append(["le", expr, ["const", sum(capped[f] for f in group)]])
    return expr
