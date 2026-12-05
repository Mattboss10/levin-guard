"""The command line: check exits 0 for a proved policy and 1 for a hole (with the calls),
replay catches a changed receipt, and a broken policy is an error, not a verdict."""

import json
from pathlib import Path

import pytest

from levin_guard.cli import main
from levin_guard.policy import Session
from tests.policies import EXAMPLES, MONEY_V2


def test_check_proves_the_fixed_policy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["check", str(EXAMPLES / "payments-v2.json"), "--proofs", str(tmp_path / "proofs")])
    out = capsys.readouterr().out
    assert code == 0
    assert "proved for any number of calls" in out
    assert "NOT CHECKED" not in out
    assert (tmp_path / "proofs" / "induction.cnf").exists()


def test_check_shows_the_hole(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["check", str(EXAMPLES / "devops-iam-v1.json")])
    out = capsys.readouterr().out
    assert code == 1
    assert "hole found" in out
    assert "open_change_ticket" in out
    assert "grant_role" in out


def test_replay_catches_a_changed_receipt(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sink = tmp_path / "receipts.jsonl"
    session = Session(MONEY_V2, sink)
    session.call("transfer_money", {"amount": 5})
    session.call("transfer_money", {"amount": 5})
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(MONEY_V2))
    assert main(["replay", str(policy), str(sink)]) == 0
    lines = sink.read_text().splitlines()
    first = json.loads(lines[1])
    first["after"] = {"spent_today": 0}
    sink.write_text(lines[0] + "\n" + json.dumps(first) + "\n")
    assert main(["replay", str(policy), str(sink)]) == 1


def test_a_broken_policy_is_an_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"name": "x", "fields": {}}))
    assert main(["check", str(bad)]) == 2
    assert main(["check", str(tmp_path / "missing.json")]) == 2
