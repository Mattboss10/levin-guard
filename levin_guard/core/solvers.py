# Copied from Levin's engine (certus/miner/solvers.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Run the pinned solvers for the reference miner and read their answers.

Solvers run through the same sandbox as validator tools (an instance could come from a
malicious peer). Answers are only candidates: the miner re-checks every one with the
validators' verifiers before submitting it.
"""

import math
import time
from dataclasses import dataclass
from enum import Enum

from levin_guard.core.assignment import parse_assignment
from levin_guard.core.dimacs import CNF, WCNF, Limits, ParseError, serialize_cnf, serialize_wcnf
from levin_guard.core.lrat import ProofConversionError, drat_to_lrat
from levin_guard.core.sandbox import SandboxLimits, run_sandboxed, tool_path

GIB = 1024**3
_ANSWER_LIMITS = Limits(max_bytes=GIB)


class Status(Enum):
    SAT = "sat"
    UNSAT = "unsat"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class SolverResult:
    status: Status
    model: tuple[int, ...] | None = None
    proof: bytes | None = None


def _limits(seconds: float, grace: float = 0.0, file_bytes: int = 64 * 1024**2) -> SandboxLimits:
    return SandboxLimits(
        wall_seconds=seconds,
        cpu_seconds=math.ceil(seconds + grace) + 1,
        memory_bytes=8 * GIB,
        file_bytes=file_bytes,
        term_grace_seconds=grace,
    )


def _model(stdout: bytes, num_vars: int) -> tuple[int, ...] | None:
    try:
        return parse_assignment(stdout, num_vars, _ANSWER_LIMITS)
    except ParseError:
        return None


def run_kissat(cnf: CNF, seconds: float) -> SolverResult:
    result = run_sandboxed(
        [tool_path("kissat"), "-q", "f.cnf"], _limits(seconds), {"f.cnf": serialize_cnf(cnf)}
    )
    if result.returncode == 10:
        model = _model(result.stdout, cnf.num_vars)
        return (
            SolverResult(Status.SAT, model) if model is not None else SolverResult(Status.UNKNOWN)
        )
    if result.returncode == 20:
        return SolverResult(Status.UNSAT)
    return SolverResult(Status.UNKNOWN)


def run_cadical_lrat(cnf: CNF, seconds: float, max_proof_bytes: int) -> SolverResult:
    """CaDiCaL with a binary LRAT proof: a model if SAT, a proof if UNSAT."""
    result = run_sandboxed(
        [tool_path("cadical"), "-q", "--lrat=true", "f.cnf", "proof.lrat"],
        _limits(seconds, file_bytes=max_proof_bytes),
        {"f.cnf": serialize_cnf(cnf)},
        outputs=["proof.lrat"],
    )
    if result.returncode == 10:
        model = _model(result.stdout, cnf.num_vars)
        return (
            SolverResult(Status.SAT, model) if model is not None else SolverResult(Status.UNKNOWN)
        )
    if result.returncode == 20 and "proof.lrat" in result.outputs:
        return SolverResult(Status.UNSAT, proof=result.outputs["proof.lrat"])
    return SolverResult(Status.UNKNOWN)


DRAT_BYTES = GIB  # kissat's DRAT proof before trimming; only the trimmed LRAT is capped


def run_kissat_lrat(cnf: CNF, seconds: float, max_proof_bytes: int) -> SolverResult:
    """kissat with a binary DRAT proof, trimmed to binary LRAT by drat-trim: a model if SAT,
    a proof if UNSAT. Trimming keeps only the lemmas the refutation uses, so the proof can
    be far smaller than CaDiCaL's (bench/results/speed_cbmc.md). Both steps share the
    time budget."""
    deadline = time.monotonic() + seconds
    formula = serialize_cnf(cnf)
    result = run_sandboxed(
        [tool_path("kissat"), "-q", "f.cnf", "proof.drat"],
        _limits(seconds, file_bytes=DRAT_BYTES),
        {"f.cnf": formula},
        outputs=["proof.drat"],
    )
    if result.returncode == 10:
        model = _model(result.stdout, cnf.num_vars)
        return (
            SolverResult(Status.SAT, model) if model is not None else SolverResult(Status.UNKNOWN)
        )
    left = deadline - time.monotonic()
    if result.returncode != 20 or "proof.drat" not in result.outputs or left < 1:
        return SolverResult(Status.UNKNOWN)
    try:
        limits = _limits(left, file_bytes=max_proof_bytes)
        proof = drat_to_lrat(cnf, result.outputs["proof.drat"], limits, binary=True)
    except ProofConversionError:  # includes a trimmed proof over the cap (file size limit)
        return SolverResult(Status.UNKNOWN)
    return SolverResult(Status.UNSAT, proof=proof)


def run_piece_prover(cnf: CNF, seconds: float, max_proof_bytes: int) -> SolverResult:
    """A fast-lane piece on one core: CaDiCaL with its LRAT proof; if that gives no answer
    (in practice, its proof went over the cap), kissat + drat-trim in the time left, whose
    trimmed proof is often far smaller (bench/results/large_proofs.md). CaDiCaL goes first
    because it is faster wherever its proof fits."""
    deadline = time.monotonic() + seconds
    result = run_cadical_lrat(cnf, seconds, max_proof_bytes)
    left = deadline - time.monotonic()
    if result.status is Status.UNKNOWN and left >= 1:
        result = run_kissat_lrat(cnf, left, max_proof_bytes)
    return result


def parse_bit_model(stdout: bytes) -> tuple[int, ...] | None:
    """Last MaxSAT Evaluation 'v 0101...' line as literals (bit i is variable i + 1)."""
    bits = None
    for line in stdout.split(b"\n"):
        if line.startswith(b"v "):
            bits = line[2:].strip()
    if bits is None or not bits or bits.strip(b"01"):
        return None
    return tuple(i if bit == ord("1") else -i for i, bit in enumerate(bits, start=1))


EVALMAXSAT_GRACE = 2.0  # seconds between SIGTERM and SIGKILL


def run_evalmaxsat(wcnf: WCNF, seconds: float) -> tuple[int, ...] | None:
    """Best assignment EvalMaxSAT found in `seconds` (it prints it on SIGTERM), or None.

    Takes up to `seconds` + EVALMAXSAT_GRACE of wall time."""
    result = run_sandboxed(
        [tool_path("evalmaxsat"), "f.wcnf"],
        _limits(seconds, grace=EVALMAXSAT_GRACE),
        {"f.wcnf": serialize_wcnf(wcnf)},
    )
    return parse_bit_model(result.stdout)
