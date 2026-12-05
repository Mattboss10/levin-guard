# Copied from Levin's engine (certus/verify/maxsat_cost.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Weighted MaxSAT certificate check: all hard clauses hold; cost = weight of soft clauses missed.

The cost is an upper bound on the instance optimum. For a partial assignment it bounds
every completion too, since unassigned literals never count as true. O(|F|).
"""

from collections.abc import Sequence

from levin_guard.core.assignment import InvalidAssignment, parse_assignment, truth_table
from levin_guard.core.dimacs import DEFAULT_LIMITS, WCNF, Limits, ParseError
from levin_guard.core.verdict import Verdict


def maxsat_cost(wcnf: WCNF, assignment: Sequence[int]) -> Verdict:
    try:
        true_lit = truth_table(wcnf.num_vars, assignment)
    except InvalidAssignment as e:
        return Verdict(False, str(e))
    offset = wcnf.num_vars
    for index, clause in enumerate(wcnf.hard):
        if not any(true_lit[lit + offset] for lit in clause):
            return Verdict(False, f"hard clause {index} is not satisfied")
    cost = sum(
        weight for weight, clause in wcnf.soft if not any(true_lit[lit + offset] for lit in clause)
    )
    return Verdict(True, f"cost {cost}", cost)


def verify_maxsat(wcnf: WCNF, answer: bytes, limits: Limits = DEFAULT_LIMITS) -> Verdict:
    """Check raw solver output against `wcnf`. Any 'o' cost claim is ignored and recomputed."""
    try:
        assignment = parse_assignment(answer, wcnf.num_vars, limits)
    except ParseError as e:
        return Verdict(False, f"malformed assignment: {e}")
    return maxsat_cost(wcnf, assignment)
