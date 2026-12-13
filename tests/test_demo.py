"""levin-guard demo: the whole story runs (the hole, the attack with and without the gate, the
signed receipts), still runs without the solver, and keeps its files on request."""

import sys
from pathlib import Path

import pytest

from levin_guard.cli import main
from levin_guard.demo import attack_calls

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demos" / "github"))
import attack  # noqa: E402
from server import SECRET  # noqa: E402


def test_the_demo_runs_the_whole_story(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "github-v1: hole found" in out and "<- breaks: not leaked" in out
    assert "github-v2: proved for any number of calls" in out
    assert f'a public pull request now says "{SECRET}"' in out  # without the gate
    assert "DENIED" in out and "never reached it" in out  # with the gate
    assert "every decision replays, every signature checks" in out


def test_without_the_solver_step_one_is_skipped_and_the_rest_runs(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("levin_guard.demo._solvers_ready", lambda: False)
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "levin-guard install-solvers" in out and "hole found" not in out
    assert "DENIED" in out and "every decision replays" in out


def test_keep_leaves_policies_and_receipts_that_replay_by_hand(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keep = tmp_path / "demo"
    assert main(["demo", "--keep", str(keep)]) == 0
    assert "Kept in" in capsys.readouterr().out
    assert (keep / "company.pem").exists() and (keep / "github-v1.json").exists()
    assert main(["replay", str(keep / "github-v2.json"), str(keep / "receipts")]) == 0


def test_the_demo_makes_the_same_calls_as_the_standalone_script() -> None:
    assert attack.CALLS == attack_calls(SECRET)
