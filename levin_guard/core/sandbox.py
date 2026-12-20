# Copied from Levin's engine (certus/verify/sandbox.py, Mattboss10/Bittensor-Subnet-Project at
# 2da403c, MIT), with upstream's start-up marker from its pull request #21 (merged 2026-12-07).
# Keep in step with upstream; local changes are marked LEVIN-GUARD.
"""Run a pinned external binary on untrusted input under hard resource limits (Linux;
macOS without the jail and the address-space limit, see "On macOS" below).

Each run gets:

- a private, empty temporary working directory, deleted afterwards;
- an environment holding only LC_ALL=C, stdin from /dev/null;
- its own session, so the whole process group is killed on timeout (after an optional
  SIGTERM grace period, which lets anytime solvers print their best answer);
- rlimits: CPU seconds, address space, max file size (which also caps the captured
  stdout/stderr, since those are redirected to files), open files, and no core dumps.

and, when bubblewrap works on the machine (owner decision 2026-10-08), a jail:

- no network, no IPC, its own PID namespace, all capabilities dropped, killed with its
  parent, in a new session;
- the whole filesystem read-only, with /home, /root, /tmp, /var/tmp and /run replaced by
  empty tmpfs mounts (wallets, tokens and sockets out of reach); only the tool's own
  directory and the private working directory are mounted back (the latter writable).

CERTUS_JAIL selects the jail: "auto" (default: used when bwrap is installed and a probe
run succeeds), "require" (validators: raise if it cannot be used, rather than run
unjailed) or "off". Runs with a SIGTERM grace period (miner-side anytime solvers) are
never jailed: bubblewrap exits on SIGTERM and kills the solver before it can print its
best answer. The jail changes no verdict: the same binary sees the same input files.

Exit status: bubblewrap reports a child killed by signal N as exit code 128 + N, as
shells do. So that jailed and unjailed runs read the same, every run maps exit codes
129-192 to "killed by signal 1-64" (a negative returncode). None of the pinned tools
exits with such a code on its own. Uses preexec_fn, so call it from a single thread.

A sandbox that never started is not a result. When the jail fails before the tool runs
(upstream found it on testnet, 2026-11-26: under load bwrap could not create a user
namespace, and an honest proof was scored as invalid), or the process cannot be created at
all, run_sandboxed raises SandboxUnavailable instead of returning: the tool never saw the
input, so callers report "unknown", never a verdict on the input.

On macOS (LEVIN-GUARD): there is no bubblewrap, so runs are not jailed, and no pidfd, so the
exit is awaited with Popen.wait (see _ExitWatch). The address-space limit is left out:
Darwin's setrlimit has been reported to refuse it on Apple silicon (EINVAL; RLIMIT_RSS is
the same limit there), which would stop every run before it starts. cake_lpr is still held
to its own heap and stack sizes (lrat.py), and every tool to the CPU and wall-clock limits.
"""

import contextlib
import functools
import os
import resource
import select
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

_REPO_TOOLS = Path(__file__).resolve().parents[2] / ".tools"


def tool_path(name: str) -> Path:
    """Pinned binary built by tools/install_solvers.sh. Never falls back to PATH."""
    # LEVIN-GUARD: LEVIN_TOOLS_DIR first; CERTUS_TOOLS_DIR still works.
    # LEVIN-GUARD: without a setting, a checkout's .tools, else ~/.levin-guard-tools (where
    # `levin-guard install-solvers` and the GitHub Action put them).
    env = os.environ.get("LEVIN_TOOLS_DIR") or os.environ.get("CERTUS_TOOLS_DIR")
    if env:
        base = Path(env)
    elif (_REPO_TOOLS / "bin" / name).is_file():
        base = _REPO_TOOLS
    else:
        base = Path.home() / ".levin-guard-tools"
    path = base / "bin" / name
    if not (path.is_file() and os.access(path, os.X_OK)):
        raise FileNotFoundError(f"{path} not found; run `levin-guard install-solvers`")
    return path


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    wall_seconds: float = 60.0
    cpu_seconds: int = 60
    memory_bytes: int = 4 * 1024**3
    file_bytes: int = 1024**2  # largest file the child may write, stdout/stderr included
    open_files: int = 32
    # On timeout: SIGTERM, wait this long, then SIGKILL. 0 kills at once (validators).
    term_grace_seconds: float = 0.0


@dataclass(frozen=True, slots=True)
class RunResult:
    returncode: int  # negative: killed by that signal
    stdout: bytes
    stderr: bytes
    timed_out: bool
    outputs: Mapping[str, bytes]  # requested files the child wrote in its working dir


JailMode = Literal["off", "auto", "require"]
HIDDEN_DIRS = ("/home", "/root", "/tmp", "/var/tmp", "/run")


class SandboxUnavailable(RuntimeError):
    """The sandbox did not start, so the tool never ran: a fault of this machine (found on
    testnet 2026-11-26: under heavy load bwrap failed with "unshare user ns: No space left on
    device"), never a verdict on the input. Callers must not read it as one: levin-guard
    reports "unknown" with this message as the reason."""


class JailUnavailable(RuntimeError):
    """CERTUS_JAIL=require, but bubblewrap is missing or does not work here."""


_MODES: dict[str, JailMode] = {"off": "off", "auto": "auto", "require": "require"}


def jail_mode() -> JailMode:
    mode = os.environ.get("CERTUS_JAIL", "auto")
    if mode not in _MODES:
        raise ValueError(f"CERTUS_JAIL must be off, auto or require, not {mode!r}")
    return _MODES[mode]


def jail_argv(
    bwrap: str, argv: Sequence[str], work: Path, started_fd: int | None = None
) -> list[str]:
    """`argv` wrapped in bubblewrap: see the module docstring. With `started_fd`, a shell
    inside the jail writes one byte to that descriptor and then execs the tool: the byte
    proves the jail started, before the tool has read any input (so no input can fake it)."""
    mounts = ["--ro-bind", "/", "/"]
    for hidden in HIDDEN_DIRS:
        if Path(hidden).is_dir() and not Path(hidden).is_symlink():
            mounts += ["--tmpfs", hidden]
    tool_dirs = []
    if argv and os.path.isabs(argv[0]):
        exe = Path(argv[0])
        tool_dirs = sorted({str(exe.parent), str(exe.resolve().parent)})
    for directory in tool_dirs:
        mounts += ["--ro-bind", directory, directory]
    mounts += ["--bind", str(work), str(work), "--dev", "/dev", "--proc", "/proc"]
    flags = ["--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL"]
    # bwrap always exports PWD; env (which execs the tool in place) drops it again.
    env = shutil.which("env") or "/usr/bin/env"
    inner = [env, "-u", "PWD", *argv]
    if started_fd is not None:
        sh = shutil.which("sh") or "/bin/sh"
        inner = [sh, "-c", f'printf 1 > /proc/self/fd/{started_fd} && exec "$@"', "sh", *inner]
    return [bwrap, *flags, *mounts, "--chdir", str(work), "--", *inner]


def _signal_status(returncode: int) -> int:
    """Exit codes 129-192 read as deaths by signal 1-64 (module docstring)."""
    return -(returncode - 128) if 128 < returncode <= 192 else returncode


@functools.cache
def working_bwrap() -> str | None:
    """Path of a bubblewrap that can run the jail on this machine, or None."""
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        return None
    with tempfile.TemporaryDirectory(prefix="certus-jail-probe-") as tmp:
        probe = jail_argv(bwrap, ["/bin/sh", "-c", "echo ok > probe"], Path(tmp))
        try:
            subprocess.run(probe, env={"LC_ALL": "C"}, capture_output=True, timeout=30, check=True)
        except (OSError, subprocess.SubprocessError):
            return None
        return bwrap if (Path(tmp) / "probe").read_bytes() == b"ok\n" else None


def _jail_for(limits: SandboxLimits, mode: JailMode) -> str | None:
    if mode == "off" or limits.term_grace_seconds > 0:
        return None
    bwrap = working_bwrap()
    if bwrap is None and mode == "require":
        raise JailUnavailable("CERTUS_JAIL=require but bubblewrap is missing or not working")
    return bwrap


def _apply_limits(limits: SandboxLimits) -> Callable[[], None]:
    # LEVIN-GUARD: no address-space limit on macOS (module docstring, "On macOS").
    address_space = sys.platform != "darwin"

    def apply() -> None:
        cpu = max(1, limits.cpu_seconds)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
        if address_space:
            resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_bytes, limits.file_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return apply


class _ExitWatch:
    """Waits for the child's exit. LEVIN-GUARD: upstream uses a pidfd, which exists only on
    Linux; elsewhere (macOS) this falls back to Popen.wait.

    With a pidfd the child stays unreaped until its group is killed, so its pid, and so the
    group id, cannot be reused in between. Popen.wait reaps the leader first; the group id
    still cannot be reused while any process of the group lives (POSIX), which is what the
    later killpg is for, so the remaining window is only a group that has already emptied."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        self._pidfd = os.pidfd_open(proc.pid) if hasattr(os, "pidfd_open") else None

    def wait(self, seconds: float) -> bool:
        """True if the child exited within `seconds`."""
        if self._pidfd is not None:
            ready, _, _ = select.select([self._pidfd], [], [], seconds)
            return bool(ready)
        try:
            self._proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            return False
        return True

    def close(self) -> None:
        if self._pidfd is not None:
            os.close(self._pidfd)
            self._pidfd = None


def run_sandboxed(
    argv: Sequence[str | Path],
    limits: SandboxLimits,
    inputs: Mapping[str, bytes] | None = None,
    outputs: Sequence[str] = (),
    jail: JailMode | None = None,
) -> RunResult:
    """Run `argv` with `inputs` written into its working directory first.

    Relative paths in `argv` resolve inside that directory. Files named in `outputs`
    are read back (at most limits.file_bytes each) if the child created them. `jail`
    overrides CERTUS_JAIL.
    """
    bwrap = _jail_for(limits, jail_mode() if jail is None else jail)
    with tempfile.TemporaryDirectory(prefix="certus-sandbox-") as tmp:
        work = Path(tmp)
        for name, data in (inputs or {}).items():
            (work / name).write_bytes(data)
        out_path, err_path = work / ".stdout", work / ".stderr"
        command = [str(a) for a in argv]
        started_r, started_w = os.pipe() if bwrap is not None else (-1, -1)
        if bwrap is not None:
            command = jail_argv(bwrap, command, work, started_w)
        with out_path.open("wb") as out, err_path.open("wb") as err:
            try:
                proc = subprocess.Popen(
                    command,
                    cwd=work,
                    env={"LC_ALL": "C"},
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=err,
                    start_new_session=True,
                    preexec_fn=_apply_limits(limits),
                    pass_fds=(started_w,) if bwrap is not None else (),
                )
            except (OSError, subprocess.SubprocessError) as e:
                # LEVIN-GUARD: the process was never created (the limits could not be set,
                # or the program could not be run): no result, so not a verdict either.
                if bwrap is not None:
                    os.close(started_r)
                raise SandboxUnavailable(f"could not start {Path(command[0]).name}: {e}") from e
            finally:
                if bwrap is not None:
                    os.close(started_w)
            watch = _ExitWatch(proc)
            try:
                finished = watch.wait(limits.wall_seconds)
                if not finished and limits.term_grace_seconds > 0:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGTERM)
                    watch.wait(limits.term_grace_seconds)
            finally:
                watch.close()
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)  # also stops grandchildren
            proc.wait()
            timed_out = not finished

        def read(path: Path) -> bytes:
            with path.open("rb") as f:
                return f.read(limits.file_bytes)

        if bwrap is not None:
            try:
                started = os.read(started_r, 1) == b"1"
            finally:
                os.close(started_r)
            if not started:
                first = read(err_path).splitlines()[:1]
                detail = first[0].decode("utf-8", "replace")[:200] if first else "no output"
                raise SandboxUnavailable(f"the jail did not start: {detail}")
        written = {name: read(work / name) for name in outputs if (work / name).is_file()}
        returncode = _signal_status(proc.returncode)
        return RunResult(returncode, read(out_path), read(err_path), timed_out, written)
