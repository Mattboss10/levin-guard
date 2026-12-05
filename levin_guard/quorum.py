"""Quorum rules, checked by the same prover.

A quorum is a group whose agreement counts as the group's decision: n members, and any q
of them form a quorum. Two questions, each answered with a checked certificate:

- Crash faults (members can stop, never lie): do any two quorums always share a member?
  If two quorums could be disjoint, two halves could decide opposite things.
- Byzantine faults (up to f members can lie): do any two quorums always share at least one
  member who is not lying? A shared liar can tell each side what it wants to hear.

Each question is a formula that is satisfiable exactly when a bad pair of quorums exists.
A model is a concrete bad pair (checked by counting); no model comes with an LRAT proof
checked by cake_lpr. `reachable` adds the other half of the rule: when the f liars stay
silent, the honest members alone must still be able to form a quorum.
"""

import math
from dataclasses import dataclass
from typing import Any

from levin_guard.cnf import Builder, lit_value, truth
from levin_guard.prover import Certified, certify


def round_up_quorum(n: int, share: float) -> int:
    """The usual rule: a share of the members, rounded up to a whole person."""
    return math.ceil(n * share - 1e-9)


@dataclass(frozen=True)
class QuorumCheck:
    n: int
    q: int
    f: int
    safe: bool  # every two quorums share an honest member (a checked proof says so)
    certificate: Certified
    example: dict[str, list[int]] | None  # a bad pair, when one exists (checked by counting)


def _members(values: Any, lits: list[int]) -> list[int]:
    return [i + 1 for i, lit in enumerate(lits) if lit_value(values, lit)]


def check_intersection(n: int, q: int, f: int = 0) -> QuorumCheck:
    """Can two quorums of q (out of n) overlap only in members who may lie (at most f)?
    With f = 0 this asks whether two quorums can be disjoint."""
    b = Builder()
    first = [b.new() for _ in range(n)]
    second = [b.new() for _ in range(n)]
    liars = [b.new() for _ in range(n)]
    b.at_least(first, q)
    b.at_least(second, q)
    b.at_most(liars, f)
    for x, y, z in zip(first, second, liars, strict=True):
        b.clause(-x, -y, z)  # every shared member is a liar
    cnf = b.cnf()
    cert = certify(cnf)
    example = None
    if cert.outcome == "sat" and cert.model is not None:
        values = truth(cert.model)
        a, c, bad = _members(values, first), _members(values, second), _members(values, liars)
        shared = sorted(set(a) & set(c))
        # The bad pair is checked by counting, independently of the solver.
        assert len(a) >= q
        assert len(c) >= q
        assert set(shared) <= set(bad)
        assert len(bad) <= f
        example = {"first": a, "second": c, "shared": shared, "liars": sorted(set(shared))}
    safe = cert.outcome == "unsat" and cert.checked
    return QuorumCheck(n, q, f, safe, cert, example)


def reachable(n: int, q: int, f: int) -> bool:
    """With f members silent, can the rest still form a quorum?"""
    return n - f >= q


def smallest_safe_quorum(n: int, f: int) -> int | None:
    """The smallest q whose quorums always share an honest member, by checking each q."""
    for q in range(1, n + 1):
        if check_intersection(n, q, f).safe:
            return q
    return None
