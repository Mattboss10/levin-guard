# Copied from Levin's engine (certus/verify/dimacs.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Strict DIMACS CNF / WCNF parsing and canonical serialization.

Input is untrusted (miner or researcher supplied). The parsers:

- check every size cap before the data it guards is stored,
- run in time linear in the input size,
- raise ParseError, and no other exception, on any bad input.

Strictness rules (anything else is rejected):

- Integers are plain ASCII decimal: no '+', no leading zeros, no '-0', at most 19 digits.
- CNF needs exactly one ``p cnf <vars> <clauses>`` header before the first clause, the
  declared clause count must match, and every clause ends with ``0``.
- WCNF accepts the MaxSAT Evaluation 2022+ format (no header, ``h`` marks hard clauses)
  and the older ``p wcnf <vars> <clauses> [<top>]`` format. In the older format a clause
  is hard iff its weight equals ``top``, and weights above ``top`` are rejected.
- Weights are integers in [1, 2**63 - 1], and the sum of soft weights must fit in
  2**63 - 1 so every cost fits in a signed 64-bit integer.
- Lines starting with ``c`` are comments. SATLIB's ``%`` terminator is not accepted.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import chain

INT64_MAX = 2**63 - 1

# Bounded digit counts keep regex matching linear and int() conversion cheap.
_UINT = rb"(?:0|[1-9][0-9]{0,18})"
_LIT = rb"(?:0|-?[1-9][0-9]{0,18})"
_WTOK = rb"(?:h|0|-?[1-9][0-9]{0,18})"
_UINT_RE = re.compile(_UINT)
LITERAL_LINE = re.compile(_LIT + rb"(?:[ \t]+" + _LIT + rb")*")
_WCNF_LINE = re.compile(_WTOK + rb"(?:[ \t]+" + _WTOK + rb")*")


class ParseError(ValueError):
    """Input is malformed or exceeds a size cap."""


@dataclass(frozen=True, slots=True)
class Limits:
    """Size caps for untrusted input. DEFAULT_LIMITS bounds any parse (answers, corpus);
    researcher jobs use the tighter queue.admission.RESEARCH_LIMITS (M7, measured)."""

    max_bytes: int = 32 * 1024 * 1024
    max_vars: int = 1_000_000
    max_clauses: int = 5_000_000
    max_literals: int = 20_000_000  # total literal occurrences across all clauses


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True, slots=True)
class CNF:
    num_vars: int
    clauses: tuple[tuple[int, ...], ...]


@dataclass(frozen=True, slots=True)
class WCNF:
    num_vars: int
    hard: tuple[tuple[int, ...], ...]
    soft: tuple[tuple[int, tuple[int, ...]], ...]  # (weight, clause)


def _content_lines(data: bytes, limits: Limits) -> Iterator[tuple[int, bytes]]:
    """Yield (line number, stripped line) for every non-blank, non-comment line."""
    if len(data) > limits.max_bytes:
        raise ParseError(f"input is {len(data)} bytes; cap is {limits.max_bytes}")
    for lineno, raw in enumerate(data.split(b"\n"), start=1):
        line = raw.strip()
        if line and line[:1] != b"c":
            yield lineno, line


def _header_uint(token: bytes, what: str, lineno: int) -> int:
    if not _UINT_RE.fullmatch(token):
        raise ParseError(f"line {lineno}: {what} must be a non-negative integer")
    return int(token)


def parse_cnf(data: bytes, limits: Limits = DEFAULT_LIMITS) -> CNF:
    num_vars = num_clauses = -1
    clauses: list[tuple[int, ...]] = []
    current: list[int] = []
    literal_count = 0

    for lineno, line in _content_lines(data, limits):
        if num_vars < 0:
            parts = line.split()
            if len(parts) != 4 or parts[0] != b"p" or parts[1] != b"cnf":
                raise ParseError(f"line {lineno}: expected 'p cnf <vars> <clauses>' header")
            num_vars = _header_uint(parts[2], "variable count", lineno)
            num_clauses = _header_uint(parts[3], "clause count", lineno)
            if num_vars > limits.max_vars:
                raise ParseError(f"{num_vars} variables; cap is {limits.max_vars}")
            if num_clauses > limits.max_clauses:
                raise ParseError(f"{num_clauses} clauses; cap is {limits.max_clauses}")
            continue

        if not LITERAL_LINE.fullmatch(line):
            raise ParseError(f"line {lineno}: expected integers")
        for token in line.split():
            if len(clauses) == num_clauses:
                raise ParseError(f"line {lineno}: more than the {num_clauses} declared clauses")
            lit = int(token)
            if lit == 0:
                clauses.append(tuple(current))
                current = []
                continue
            if abs(lit) > num_vars:
                raise ParseError(f"line {lineno}: literal {lit} exceeds {num_vars} variables")
            literal_count += 1
            if literal_count > limits.max_literals:
                raise ParseError(f"more than {limits.max_literals} literals")
            current.append(lit)

    if num_vars < 0:
        raise ParseError("missing 'p cnf' header")
    if current:
        raise ParseError("last clause is not terminated by 0")
    if len(clauses) != num_clauses:
        raise ParseError(f"{len(clauses)} clauses but header declares {num_clauses}")
    return CNF(num_vars, tuple(clauses))


def parse_wcnf(data: bytes, limits: Limits = DEFAULT_LIMITS) -> WCNF:
    lines = _content_lines(data, limits)
    first = next(lines, None)

    declared_vars = declared_clauses = 0
    top: int | None = None
    if first is not None and first[1][:1] == b"p":
        legacy = True
        lineno, line = first
        parts = line.split()
        if len(parts) not in (4, 5) or parts[0] != b"p" or parts[1] != b"wcnf":
            raise ParseError(f"line {lineno}: expected 'p wcnf <vars> <clauses> [<top>]' header")
        declared_vars = _header_uint(parts[2], "variable count", lineno)
        declared_clauses = _header_uint(parts[3], "clause count", lineno)
        if len(parts) == 5:
            top = _header_uint(parts[4], "top", lineno)
            if not 1 <= top <= INT64_MAX:
                raise ParseError(f"line {lineno}: top must be in [1, 2**63 - 1]")
        if declared_vars > limits.max_vars:
            raise ParseError(f"{declared_vars} variables; cap is {limits.max_vars}")
        if declared_clauses > limits.max_clauses:
            raise ParseError(f"{declared_clauses} clauses; cap is {limits.max_clauses}")
    else:
        legacy = False
        if first is not None:
            lines = chain([first], lines)
    max_var = declared_vars if legacy else limits.max_vars
    max_clauses = declared_clauses if legacy else limits.max_clauses

    hard: list[tuple[int, ...]] = []
    soft: list[tuple[int, tuple[int, ...]]] = []
    soft_sum = 0
    highest_var = 0
    literal_count = 0
    current: list[int] = []
    weight: int | None = None  # None while the current clause is hard
    in_clause = False

    for lineno, line in lines:
        if not _WCNF_LINE.fullmatch(line):
            raise ParseError(f"line {lineno}: expected weights and literals")
        for token in line.split():
            if not in_clause:
                if len(hard) + len(soft) == max_clauses:
                    raise ParseError(f"line {lineno}: more than {max_clauses} clauses")
                if token == b"h":
                    if legacy:
                        raise ParseError(f"line {lineno}: 'h' is not valid in 'p wcnf' format")
                    weight = None
                else:
                    w = int(token)
                    if not 1 <= w <= INT64_MAX:
                        raise ParseError(f"line {lineno}: weight {w} not in [1, 2**63 - 1]")
                    if top is not None and w > top:
                        raise ParseError(f"line {lineno}: weight {w} exceeds top {top}")
                    weight = None if w == top else w
                in_clause = True
                continue
            if token == b"h":
                raise ParseError(f"line {lineno}: 'h' is only valid at the start of a clause")
            lit = int(token)
            if lit == 0:
                if weight is None:
                    hard.append(tuple(current))
                else:
                    soft_sum += weight
                    if soft_sum > INT64_MAX:
                        raise ParseError("sum of soft weights exceeds 2**63 - 1")
                    soft.append((weight, tuple(current)))
                current = []
                in_clause = False
                continue
            var = abs(lit)
            if var > max_var:
                raise ParseError(f"line {lineno}: literal {lit} exceeds {max_var} variables")
            highest_var = max(highest_var, var)
            literal_count += 1
            if literal_count > limits.max_literals:
                raise ParseError(f"more than {limits.max_literals} literals")
            current.append(lit)

    if in_clause:
        raise ParseError("last clause is not terminated by 0")
    if legacy and len(hard) + len(soft) != declared_clauses:
        raise ParseError(f"{len(hard) + len(soft)} clauses but header declares {declared_clauses}")
    if top is not None and soft_sum >= top:
        raise ParseError(f"top {top} must exceed the sum of soft weights {soft_sum}")
    return WCNF(declared_vars if legacy else highest_var, tuple(hard), tuple(soft))


def _clause_line(clause: tuple[int, ...], *prefix: str) -> str:
    return " ".join([*prefix, *map(str, clause), "0"])


def serialize_cnf(cnf: CNF) -> bytes:
    """Canonical DIMACS: header, then one clause per line in stored order."""
    lines = [f"p cnf {cnf.num_vars} {len(cnf.clauses)}"]
    lines.extend(_clause_line(clause) for clause in cnf.clauses)
    return ("\n".join(lines) + "\n").encode("ascii")


def serialize_wcnf(wcnf: WCNF) -> bytes:
    """Canonical WCNF in the 2022+ format: hard clauses, then soft, each in stored order.

    The format has no header, so a re-parse gives num_vars = highest variable used.
    """
    lines = [_clause_line(clause, "h") for clause in wcnf.hard]
    lines.extend(_clause_line(clause, str(weight)) for weight, clause in wcnf.soft)
    return "".join(line + "\n" for line in lines).encode("ascii")
