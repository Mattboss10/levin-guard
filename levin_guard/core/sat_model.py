# Copied from Levin's engine (certus/verify/sat_model.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""SAT certificate check: does an assignment satisfy every clause? O(|F|)."""

from collections.abc import Sequence

from levin_guard.core.assignment import InvalidAssignment, parse_assignment, truth_table
from levin_guard.core.dimacs import CNF, DEFAULT_LIMITS, Limits, ParseError
from levin_guard.core.verdict import Verdict


def check_model(cnf: CNF, assignment: Sequence[int]) -> Verdict:
    try:
        true_lit = truth_table(cnf.num_vars, assignment)
    except InvalidAssignment as e:
        return Verdict(False, str(e))
    offset = cnf.num_vars
    for index, clause in enumerate(cnf.clauses):
        if not any(true_lit[lit + offset] for lit in clause):
            return Verdict(False, f"clause {index} is not satisfied")
    return Verdict(True, "all clauses satisfied")


def verify_sat(cnf: CNF, answer: bytes, limits: Limits = DEFAULT_LIMITS) -> Verdict:
    """Check raw solver output against `cnf`. Never raises on bad answers."""
    try:
        assignment = parse_assignment(answer, cnf.num_vars, limits)
    except ParseError as e:
        return Verdict(False, f"malformed assignment: {e}")
    return check_model(cnf, assignment)
