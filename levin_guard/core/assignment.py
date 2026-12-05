# Copied from Levin's engine (certus/verify/assignment.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Parsing and validating miner-supplied truth assignments.

A clause counts as satisfied only if one of its literals is assigned true. Unassigned
variables never satisfy anything, so a partial assignment is a sound certificate: every
completion of it satisfies at least the same clauses.
"""

from collections.abc import Sequence

from levin_guard.core.dimacs import DEFAULT_LIMITS, LITERAL_LINE, Limits, ParseError

_IGNORED_PREFIXES = (b"s ", b"s\t", b"o ", b"o\t")


class InvalidAssignment(ValueError):
    """Assignment is out of range, repeats a variable, or contradicts itself."""


def parse_assignment(
    data: bytes, num_vars: int, limits: Limits = DEFAULT_LIMITS
) -> tuple[int, ...]:
    """Parse SAT-competition solver output: 'v' lines of literals, ended by a single 0.

    'c' comments, the 's' status line and 'o' cost lines are skipped. They are claims;
    the verifier recomputes everything from the literals.
    """
    if len(data) > limits.max_bytes:
        raise ParseError(f"answer is {len(data)} bytes; cap is {limits.max_bytes}")
    literals: list[int] = []
    terminated = False
    for lineno, raw in enumerate(data.split(b"\n"), start=1):
        line = raw.strip()
        if not line or line[:1] == b"c" or line[:2] in _IGNORED_PREFIXES:
            continue
        if line != b"v" and line[:2] not in (b"v ", b"v\t"):
            raise ParseError(f"line {lineno}: expected a 'v' line")
        body = line[1:].strip()
        if body and not LITERAL_LINE.fullmatch(body):
            raise ParseError(f"line {lineno}: expected integers")
        for token in body.split():
            if terminated:
                raise ParseError(f"line {lineno}: literals after the terminating 0")
            lit = int(token)
            if lit == 0:
                terminated = True
            elif len(literals) == num_vars:
                raise ParseError(f"more literals than the {num_vars} variables")
            else:
                literals.append(lit)
    if not terminated:
        raise ParseError("assignment is not terminated by 0")
    return tuple(literals)


def truth_table(num_vars: int, assignment: Sequence[int]) -> bytearray:
    """Return t with t[lit + num_vars] == 1 iff literal `lit` is assigned true."""
    table = bytearray(2 * num_vars + 1)
    for lit in assignment:
        if lit == 0 or abs(lit) > num_vars:
            raise InvalidAssignment(f"literal {lit} outside 1..{num_vars}")
        if table[lit + num_vars]:
            raise InvalidAssignment(f"variable {abs(lit)} assigned twice")
        if table[num_vars - lit]:
            raise InvalidAssignment(f"variable {abs(lit)} assigned both values")
        table[lit + num_vars] = 1
    return table
