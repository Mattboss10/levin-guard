"""The CI checker: proved policies pass; a hole fails with the calls that break the goal, as a
summary for the job page and an annotation on the policy file; a broken file is an error."""

from pathlib import Path

import pytest

from levin_guard.ci import main
from tests.policies import EXAMPLES


def test_fixed_policies_pass_and_the_summary_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert main([str(p) for p in sorted(EXAMPLES.glob("*-v2.json"))]) == 0
    text = summary.read_text()
    assert text.count("proved: proved for any number of calls") == len(list(EXAMPLES.glob("*-v2.json")))
    assert "::error" not in capsys.readouterr().out


def test_a_hole_fails_with_the_calls(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([str(EXAMPLES / "payments-v2.json"), str(EXAMPLES / "support-data-v1.json")])
    out = capsys.readouterr().out
    assert code == 1
    assert "read_customer_db() -> approve_export() -> send_email()" in out
    assert "breaks the goal `" in out  # the summary names the goal, not just the calls
    assert "::error file=" in out and "support-data-v1.json" in out


def test_a_broken_file_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main([str(bad)]) == 1
    assert "not checked" in capsys.readouterr().out
    assert main([]) == 2
