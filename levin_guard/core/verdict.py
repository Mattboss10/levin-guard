# Copied from Levin's engine (certus/verify/verdict.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT). Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Result type shared by all verifiers."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Verdict:
    """Outcome of verifying one answer.

    `reason` is deterministic for a given input, so validator logs can be replayed to
    re-derive weights (B6).
    """

    ok: bool
    reason: str
    cost: int | None = None  # MaxSAT only: total weight of soft clauses not satisfied
    # Rejected only because a time/memory/size limit was hit, not because the answer was
    # shown wrong. Scoring decides how to treat these (proof bombs, B4).
    resource_limited: bool = False
