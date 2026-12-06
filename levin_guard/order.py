"""When the order of two calls cannot matter, check only one order.

Two tools commute when neither one's rule or effects read a field the other writes, except
fields both only add to ("f = f + something that reads neither tool's other writes"). Then
swapping two neighbouring calls keeps both allowed and ends in the same state. So any
sequence of allowed calls has a reordering, with the same end state, in which commuting
tools appear in a fixed order; checking only those sequences asks the same question. This
removes the many orders of the same calls that otherwise swamp the solver.
"""

from collections.abc import Sequence
from typing import Any

from levin_guard.policy import Policy


def _reads(expr: Sequence[Any]) -> set[str]:
    op = expr[0]
    if op in ("state", "flag"):
        return {expr[1]}
    if op in ("const", "arg", "true", "false"):
        return set()
    return {f for part in expr[1:] for f in _reads(part)}


def _is_add_to_self(field: str, expr: Sequence[Any]) -> tuple[bool, set[str]]:
    """Is `expr` field + e (in either order), and which fields does e read?"""
    if expr[0] == "add":
        for mine, other in ((expr[1], expr[2]), (expr[2], expr[1])):
            if list(mine) == ["state", field]:
                return True, _reads(other)
    return False, set()


def commute(policy: Policy, a: str, b: str) -> bool:
    if a == b:
        return True
    ta, tb = policy["tools"][a], policy["tools"][b]
    writes_a, writes_b = set(ta.get("effects", {})), set(tb.get("effects", {}))
    shared = writes_a & writes_b
    for target in shared:
        if policy["fields"][target]["kind"] != "int":
            return False
        for tool in (ta, tb):
            ok, reads = _is_add_to_self(target, tool["effects"][target])
            if not ok or reads & (writes_a | writes_b):
                return False
    for tool, other_writes in ((ta, writes_b), (tb, writes_a)):
        if _reads(tool.get("allow", ["true"])) & other_writes:
            return False
        for target, value in tool.get("effects", {}).items():
            reads = _reads(value) - ({target} if target in shared else set())
            if reads & other_writes:
                return False
    return True


def commuting_pairs(policy: Policy) -> set[tuple[str, str]]:
    names = list(policy["tools"])
    return {(x, y) for i, x in enumerate(names) for y in names[i + 1 :] if commute(policy, x, y)}
