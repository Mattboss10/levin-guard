# Copied from Levin's engine (certus/verify/lrat.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""UNSAT certificate check: an LRAT proof verified by cake_lpr, a formally verified checker (B2).

Validators accept only LRAT (text or binary; cake_lpr reads both). The checker is given
our canonical serialization of the formula, never miner-supplied formula bytes, so a
proof is always checked against exactly the instance that was asked.

cake_lpr exits 0 whether or not a proof checks. Success is decided only by its stdout
being exactly "s VERIFIED UNSAT".

A proof that needs more time or memory than the limits allow is rejected, so verdicts
depend on the limits. Keep the proof-size cap far below what the limits can check, so
the same proof gets the same verdict on any validator machine (B6).

Before cake_lpr runs, a linear scan rejects two shapes that no valid proof has and that
cake_lpr reads in more than linear time (measured 2026-10-25, bench/results/lrat_limits.md):
in a text proof, a run of more than MAX_TEXT_TOKEN bytes without a space, tab or line break
(1 MiB of digits: 39 s); in a binary proof (first byte "a" or "d", as cake_lpr reads it),
a number of more than MAX_VARINT_BYTES bytes (1 MiB of continuation bytes: over the 120 s
limit). Every number in a proof under the cap fits in 64 bits: at most 20 decimal digits
with a sign, or 10 bytes of binary LRAT's variable-length encoding. Such a proof is shown
wrong, not resource limited, so it cannot buy validator time for free.
"""

import re
import signal
from dataclasses import dataclass, field
from pathlib import Path

from levin_guard.core.dimacs import CNF, serialize_cnf
from levin_guard.core.sandbox import SandboxLimits, run_sandboxed, tool_path
from levin_guard.core.verdict import Verdict

VERIFIED_STDOUT = b"s VERIFIED UNSAT\n"
# Signals the sandbox's rlimits deliver (CPU, file size; SIGKILL for the hard CPU limit).
_LIMIT_SIGNALS = (signal.SIGXCPU, signal.SIGXFSZ, signal.SIGKILL)
# cake_lpr's own messages (basis_ffi.c at the pinned commit) when memory runs out or the
# heap/stack flags derived from the limit are too small to start.
_LIMIT_MESSAGES = (
    b"CakeML heap space exhausted",
    b"CakeML stack space exhausted",
    b"failed to allocate sufficient CakeML heap and stack space",
    b"Too small requested heap",
)


MAX_TEXT_TOKEN = 21  # "-" and 20 digits: any 64-bit number
MAX_VARINT_BYTES = 10  # 9 continuation bytes and a final one: any 64-bit number, doubled
_LONG_TOKEN = re.compile(rb"[^ \t\r\n]{%d,}" % (MAX_TEXT_TOKEN + 1))
_LONG_VARINT = re.compile(rb"[\x80-\xff]{%d,}" % MAX_VARINT_BYTES)


def malformed(proof: bytes) -> str | None:
    """Why `proof` cannot be a valid LRAT proof by its shape alone (module docstring), or
    None. Linear time; never rejects a proof cake_lpr could accept under the cap."""
    if proof[:1] in (b"a", b"d"):
        if _LONG_VARINT.search(proof):
            return f"a binary number longer than {MAX_VARINT_BYTES} bytes"
    elif _LONG_TOKEN.search(proof):
        return f"a token longer than {MAX_TEXT_TOKEN} characters"
    return None


@dataclass(frozen=True, slots=True)
class LratLimits:
    # Calibrated on env:vm (bench/results/lrat_limits.md): the slowest cap-size bomb checks
    # in 14.3 s (12% of the time limit) and the most memory-hungry needs 1280 MiB.
    max_proof_bytes: int = 64 * 1024**2
    sandbox: SandboxLimits = field(
        default_factory=lambda: SandboxLimits(
            wall_seconds=120, cpu_seconds=120, memory_bytes=4 * 1024**3
        )
    )


DEFAULT_LRAT_LIMITS = LratLimits()


def _first_line(data: bytes) -> str:
    line = data.strip().split(b"\n", 1)[0] if data.strip() else b""
    return line[:200].decode("ascii", errors="replace")


def _memory_flags(memory_bytes: int) -> list[str]:
    """Size CakeML's heap and stack to fit inside the sandbox's address-space limit."""
    total_mb = memory_bytes // 1024**2
    return [f"--CML_HEAP_SIZE={total_mb * 5 // 8}", f"--CML_STACK_SIZE={total_mb // 8}"]


def check_lrat(
    cnf: CNF,
    proof: bytes,
    limits: LratLimits = DEFAULT_LRAT_LIMITS,
    checker: Path | None = None,
) -> Verdict:
    """Verify that `proof` refutes `cnf`. Never raises on bad proofs. Raises
    SandboxUnavailable when the jail itself could not start: that is not a verdict."""
    if len(proof) > limits.max_proof_bytes:
        reason = f"proof is {len(proof)} bytes; cap is {limits.max_proof_bytes}"
        return Verdict(False, reason, resource_limited=True)
    shape = malformed(proof)
    if shape is not None:
        return Verdict(False, f"proof rejected unread: {shape}")
    exe = checker or tool_path("cake_lpr")
    result = run_sandboxed(
        [exe, *_memory_flags(limits.sandbox.memory_bytes), "formula.cnf", "proof.lrat"],
        limits.sandbox,
        inputs={"formula.cnf": serialize_cnf(cnf), "proof.lrat": proof},
    )
    if result.timed_out:
        return Verdict(False, "proof check timed out", resource_limited=True)
    if result.returncode < 0:
        limited = -result.returncode in _LIMIT_SIGNALS
        return Verdict(False, f"checker killed by signal {-result.returncode}", None, limited)
    if result.returncode == 0 and result.stdout == VERIFIED_STDOUT:
        return Verdict(True, "proof verified")
    detail = _first_line(result.stderr) or _first_line(result.stdout) or "no output"
    limited = any(message in result.stderr for message in _LIMIT_MESSAGES)
    return Verdict(False, f"proof rejected: {detail}", None, limited)


DRAT_TRIM_LIMITS = SandboxLimits(file_bytes=256 * 1024**2)  # LRAT output can be large


class ProofConversionError(RuntimeError):
    """drat-trim did not verify the DRAT proof, so no LRAT proof was produced."""


def drat_to_lrat(
    cnf: CNF,
    drat: bytes,
    limits: SandboxLimits = DRAT_TRIM_LIMITS,
    tool: Path | None = None,
    binary: bool = False,
) -> bytes:
    """Miner-side helper: turn a DRAT proof (e.g. from kissat) into LRAT with drat-trim.

    drat-trim checks the DRAT proof backwards and keeps only the lemmas the refutation
    uses. `binary` writes binary LRAT (drat-trim -C), which cake_lpr also reads.

    Validators never call this. They accept only LRAT, and the result goes through
    check_lrat like any other proof.
    """
    exe = tool or tool_path("drat-trim")
    seconds = str(max(1, int(limits.wall_seconds)))
    argv: list[str | Path] = [exe, "formula.cnf", "proof.drat", "-L", "proof.lrat", "-w"]
    argv += ["-t", seconds] + (["-C"] if binary else [])
    result = run_sandboxed(
        argv,
        limits,
        inputs={"formula.cnf": serialize_cnf(cnf), "proof.drat": drat},
        outputs=["proof.lrat"],
    )
    lines = [line.strip(b"\r ") for line in result.stdout.split(b"\n")]
    if result.timed_out or result.returncode != 0 or b"s VERIFIED" not in lines:
        detail = "timed out" if result.timed_out else f"exit {result.returncode}"
        raise ProofConversionError(f"drat-trim did not verify the proof ({detail})")
    if "proof.lrat" not in result.outputs:
        raise ProofConversionError("drat-trim wrote no LRAT file")
    return result.outputs["proof.lrat"]
