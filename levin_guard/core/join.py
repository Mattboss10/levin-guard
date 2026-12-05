# Copied from Levin's engine (certus/fastlane/join.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""The checked join: one answer for F from its pieces' answers (B1, B2).

- SAT: a model from any piece that satisfies F itself answers the query (a model of
  F ∧ c is a model of F).
- UNSAT: every piece refuted by a checked LRAT proof for F ∧ cube, and the cubes cover
  every assignment. If F had a model, it would satisfy some cube c (the cover), hence
  F ∧ c, contradicting that piece's refutation.

Nothing is trusted: the join returns "unknown" unless the checks pass.
"""

from collections.abc import Callable, Sequence
from typing import Literal

from levin_guard.core.cubes import Cube, covers, with_cube
from levin_guard.core.answer import Answer, AnswerKind, verify_answer
from levin_guard.core.dimacs import CNF

Outcome = Literal["sat", "unsat", "unknown"]


def _check(formula: CNF, answer: Answer) -> bool:
    return verify_answer(formula, answer).ok


def join(
    cnf: CNF,
    results: Sequence[tuple[Cube, Answer | None]],
    check: Callable[[CNF, Answer], bool] = _check,
) -> tuple[Outcome, Cube | None]:
    """Checked answer for F from its pieces: ("sat", the cube whose model satisfies F),
    ("unsat", None) when every piece's refutation checks and the cubes cover, else
    ("unknown", None). `check` must be sound (the validators' verifiers by default)."""
    for cube, answer in results:
        if answer is not None and answer.kind is AnswerKind.MODEL and check(cnf, answer):
            return "sat", cube
    cubes = [cube for cube, _ in results]
    if any(abs(lit) > cnf.num_vars for cube in cubes for lit in cube) or not covers(cubes):
        return "unknown", None
    for cube, answer in results:
        if answer is None or answer.kind is not AnswerKind.LRAT:
            return "unknown", None
        if not check(with_cube(cnf, cube), answer):
            return "unknown", None
    return "unsat", None
