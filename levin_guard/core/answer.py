# Copied from Levin's engine (certus/protocol/answer.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Miner answers: one envelope for every problem class (protocol v1).

    encoded = b"certus-answer-v1 " + kind + b"\\n" + payload

kind "model": payload is SAT-competition "v" lines (literals, ended by 0); for SAT and
              MaxSAT instances.
kind "lrat":  payload is an LRAT refutation, text or binary; for SAT-family instances only.
kind "pieces": payload is a manifest of per-piece LRAT proofs over a public split
              (levin_guard.core.pieces); for Certified Frontier instances only, checked by
              sampling pieces, never by verify_answer.

MaxSAT Evaluation bit-string models ("v 0101") are not accepted: "v 0" is the empty
assignment as literals but x1 = false as bits, and those get different verdicts. Miners
convert to literals.
"""

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from levin_guard.core.assignment import parse_assignment
from levin_guard.core.dimacs import CNF, DEFAULT_LIMITS, WCNF, ParseError
from levin_guard.core.lrat import DEFAULT_LRAT_LIMITS, LratLimits, check_lrat
from levin_guard.core.maxsat_cost import verify_maxsat
from levin_guard.core.sat_model import verify_sat
from levin_guard.core.verdict import Verdict

HEADER = b"certus-answer-v1 "
_LITERALS_PER_LINE = 64


class AnswerKind(Enum):
    MODEL = "model"
    LRAT = "lrat"
    PIECES = "pieces"


@dataclass(frozen=True, slots=True)
class Answer:
    kind: AnswerKind
    payload: bytes


def encode_answer(answer: Answer) -> bytes:
    return HEADER + answer.kind.value.encode("ascii") + b"\n" + answer.payload


def decode_answer(data: bytes, max_bytes: int = DEFAULT_LRAT_LIMITS.max_proof_bytes + 64) -> Answer:
    if len(data) > max_bytes:
        raise ParseError(f"answer is {len(data)} bytes; cap is {max_bytes}")
    if not data.startswith(HEADER):
        raise ParseError("missing 'certus-answer-v1' header")
    kind, sep, payload = data[len(HEADER) :].partition(b"\n")
    if not sep:
        raise ParseError("header line is not terminated")
    try:
        return Answer(AnswerKind(kind.decode("ascii")), payload)
    except (UnicodeDecodeError, ValueError):
        raise ParseError(f"unknown answer kind {kind[:20]!r}") from None


def model_answer(assignment: Sequence[int]) -> Answer:
    """Canonical model payload: literals sorted by variable, 64 per 'v' line, final 0."""
    lits = sorted(assignment, key=abs)
    lines = [
        "v " + " ".join(map(str, lits[i : i + _LITERALS_PER_LINE]))
        for i in range(0, len(lits), _LITERALS_PER_LINE)
    ]
    lines.append("v 0")
    return Answer(AnswerKind.MODEL, ("\n".join(lines) + "\n").encode("ascii"))


def verify_answer(
    formula: CNF | WCNF,
    answer: Answer,
    lrat_limits: LratLimits = DEFAULT_LRAT_LIMITS,
    checker: Path | None = None,
) -> Verdict:
    """Check an answer against the instance it claims to solve. Never raises on bad input."""
    if isinstance(formula, WCNF):
        if answer.kind is not AnswerKind.MODEL:
            return Verdict(False, "MaxSAT answers must be models")
        return verify_maxsat(formula, answer.payload)
    if answer.kind is AnswerKind.MODEL:
        return verify_sat(formula, answer.payload)
    if answer.kind is AnswerKind.PIECES:
        return Verdict(False, "split answers are checked by sampled pieces, not here")
    return check_lrat(formula, answer.payload, lrat_limits, checker)


def model_digest(assignment: Iterable[int]) -> bytes:
    """Order-independent fingerprint of an assignment: same literal set, same digest."""
    canonical = " ".join(map(str, sorted(set(assignment), key=lambda lit: (abs(lit), lit))))
    return hashlib.sha256(b"model\x00" + canonical.encode("ascii")).digest()


def proof_digest(proof: bytes) -> bytes:
    return hashlib.sha256(b"proof\x00" + proof).digest()


def answer_digest(formula: CNF | WCNF, answer: Answer) -> bytes:
    """Fingerprint for duplicate detection in scoring: the model's literal set, or the
    proof bytes. An unparsable model falls back to its raw bytes (it is invalid anyway)."""
    if answer.kind is AnswerKind.LRAT:
        return proof_digest(answer.payload)
    if answer.kind is AnswerKind.PIECES:
        return hashlib.sha256(b"pieces\x00" + answer.payload).digest()
    try:
        return model_digest(parse_assignment(answer.payload, formula.num_vars, DEFAULT_LIMITS))
    except ParseError:
        return proof_digest(b"unparsable-model\x00" + answer.payload)
