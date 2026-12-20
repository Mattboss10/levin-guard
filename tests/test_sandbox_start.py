"""A sandbox that does not start is this machine's fault, never a verdict.

Upstream found it on Levin's testnet (round 134, 2026-11-26): under load bwrap could not create a
user namespace, cake_lpr never ran, and an honest proof was scored as invalid. Here the same case
must end as "unknown" with the reason, never as "proof rejected". The last tests cover what macOS
needs from the same code: no pidfd, and no address-space limit (Darwin can refuse it)."""

import os
import shutil
import stat
from pathlib import Path

import pytest

import levin_guard.core.sandbox as sandbox
import levin_guard.prover as prover
from levin_guard.core.dimacs import CNF
from levin_guard.core.lrat import check_lrat
from levin_guard.core.sandbox import SandboxLimits, SandboxUnavailable, run_sandboxed
from levin_guard.report import describe
from tests.policies import K8S_V2

LIMITS = SandboxLimits()
# /bin/true and /bin/false do not exist on macOS (they live in /usr/bin there).
TRUE = shutil.which("true") or "/usr/bin/true"
FALSE = shutil.which("false") or "/usr/bin/false"
BWRAP_ERROR = "bwrap: unshare user ns: No space left on device"


def broken_bwrap(tmp_path: Path) -> str:
    """A stand-in for bwrap that fails before starting anything, as on 2026-11-26."""
    fake = tmp_path / "bwrap"
    fake.write_text(f"#!/bin/sh\necho '{BWRAP_ERROR}' >&2\nexit 1\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return str(fake)


def test_a_jail_that_does_not_start_raises_instead_of_returning_a_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "_jail_for", lambda limits, mode: broken_bwrap(tmp_path))
    with pytest.raises(SandboxUnavailable, match="No space left"):
        run_sandboxed([TRUE], LIMITS)


def test_the_proof_checker_raises_too_rather_than_calling_the_proof_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox, "_jail_for", lambda limits, mode: broken_bwrap(tmp_path))
    cnf = CNF(1, ((1,), (-1,)))
    with pytest.raises(SandboxUnavailable):
        check_lrat(cnf, b"3 0 1 2 0\n", checker=Path(FALSE))


def test_a_process_that_cannot_be_created_raises_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """Limits the system refuses (as Darwin can) stop the child before it runs anything."""

    def refused(limits: SandboxLimits):  # type: ignore[no-untyped-def]
        def apply() -> None:
            raise ValueError("setrlimit refused")

        return apply

    monkeypatch.setattr(sandbox, "_apply_limits", refused)
    with pytest.raises(SandboxUnavailable, match="could not start true"):
        run_sandboxed([TRUE], LIMITS, jail="off")


def test_a_program_that_cannot_be_run_raises_too(tmp_path: Path) -> None:
    with pytest.raises(SandboxUnavailable, match="could not start missing-tool"):
        run_sandboxed([str(tmp_path / "missing-tool")], LIMITS, jail="off")


needs_jail = pytest.mark.skipif(sandbox.working_bwrap() is None, reason="bubblewrap cannot run a jail here")


@needs_jail
def test_a_tool_that_prints_bwraps_error_is_still_an_ordinary_result() -> None:
    """The marker is written before the tool runs, so nothing a tool (or a proof it reads)
    prints can make the prover think its own jail failed."""
    result = run_sandboxed(["/bin/sh", "-c", f"echo '{BWRAP_ERROR}' >&2; exit 1"], LIMITS, jail="require")
    assert result.returncode == 1
    assert b"No space left" in result.stderr


@needs_jail
def test_a_normal_jailed_run_is_unchanged() -> None:
    result = run_sandboxed(["/bin/sh", "-c", "echo hello"], LIMITS, jail="require")
    assert (result.returncode, result.stdout) == (0, b"hello\n")


def refuse(*args: object, **kwargs: object) -> None:
    raise SandboxUnavailable(f"the jail did not start: {BWRAP_ERROR}")


def test_check_says_unknown_and_why_when_the_proof_checker_cannot_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("levin_guard.core.solvers")
    try:
        sandbox.tool_path("cadical")
    except FileNotFoundError:
        pytest.skip("needs the pinned solver (levin-guard install-solvers)")
    monkeypatch.setattr(prover, "check_lrat", refuse)
    report = prover.analyse(K8S_V2, 3)
    assert report["verdict"] == "unknown"
    text = "\n".join(describe(report))
    assert "the proof checker could not start on this machine, so nothing was decided" in text
    assert "rejected" not in text and "invalid" not in text


def test_check_says_unknown_and_why_when_the_solver_cannot_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prover, "run_cadical_lrat", refuse)
    report = prover.analyse(K8S_V2, 3)
    assert report["verdict"] == "unknown"
    assert "the solver could not start on this machine" in "\n".join(describe(report))


def test_without_a_pidfd_runs_and_time_limits_behave_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    """macOS has no os.pidfd_open: the wait falls back to Popen.wait."""
    monkeypatch.delattr(os, "pidfd_open", raising=False)
    done = run_sandboxed(["/bin/sh", "-c", "echo hi"], LIMITS, jail="off")
    assert (done.returncode, done.stdout, done.timed_out) == (0, b"hi\n", False)
    slow = run_sandboxed(["/bin/sh", "-c", "sleep 5"], SandboxLimits(wall_seconds=0.5), jail="off")
    assert slow.timed_out and slow.returncode < 0
    graceful = SandboxLimits(wall_seconds=0.5, term_grace_seconds=2.0)
    script = 'trap "echo best answer; exit 3" TERM; sleep 5 & wait'
    anytime = run_sandboxed(["/bin/sh", "-c", script], graceful, jail="off")
    assert anytime.timed_out and anytime.returncode == 3 and anytime.stdout == b"best answer\n"


def test_the_address_space_limit_is_left_out_on_macos_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    monkeypatch.setattr(sandbox.resource, "setrlimit", lambda which, limits: calls.append(which))
    for platform, expected in (("darwin", False), ("linux", True)):
        calls.clear()
        monkeypatch.setattr(sandbox.sys, "platform", platform)
        sandbox._apply_limits(LIMITS)()
        assert (sandbox.resource.RLIMIT_AS in calls) is expected
        assert sandbox.resource.RLIMIT_CPU in calls and sandbox.resource.RLIMIT_FSIZE in calls
