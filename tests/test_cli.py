"""The command line: check exits 0 for a proved policy and 1 for a hole (with the calls),
replay catches a changed receipt, and a broken policy is an error, not a verdict."""

import json
import sys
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


def test_check_names_the_goal_that_breaks_in_plain_words(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["check", str(EXAMPLES / "payments-v1.json")])
    out = capsys.readouterr().out
    assert code == 1
    assert "3. transfer_money" in out and "<- breaks: spent_today <= 10" in out
    assert "variables" not in out and "proof checked" not in out  # solver lines only with --verbose
    main(["check", str(EXAMPLES / "payments-v1.json"), "--verbose"])
    assert "proof checked by cake_lpr" in capsys.readouterr().out


def test_check_finds_the_missing_floor_in_the_autonomy_levels_example(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["check", str(EXAMPLES / "k8s-autonomy-v1.json")]) == 1
    out = capsys.readouterr().out
    assert "3. scale_down_prod" in out and "<- breaks: prod_scaled_down <= prod_scaled_up + 2" in out
    assert main(["check", str(EXAMPLES / "k8s-autonomy-v2.json")]) == 0
    assert "not prod_namespace_deleted" in capsys.readouterr().out


@pytest.mark.parametrize(("command", "module"), [("demo", "levin_guard.demo"), ("proxy", "anyio")])
def test_a_missing_extra_is_one_line_not_a_traceback(
    command: str, module: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, module, None)  # importing it now fails as if not installed
    args = [command] if command == "demo" else [command, str(EXAMPLES / "files-v2.json"), "--", "true"]
    assert main(args) == 2
    assert 'pip install "levin-guard[mcp]"' in capsys.readouterr().err


def test_check_says_which_goal_was_proved(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(EXAMPLES / "payments-v2.json")]) == 0
    out = capsys.readouterr().out
    assert "Goal: spent_today <= 10" in out
    assert " proofs, each checked by cake_lpr" in out
    assert "variables" not in out


def test_examples_lists_and_prints_the_sample_policies(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["examples"]) == 0
    listing = capsys.readouterr().out
    assert "payments-v1" in listing and "payments-v2" in listing and "github-v2" in listing
    assert main(["examples", "payments-v2"]) == 0
    printed = capsys.readouterr().out
    assert json.loads(printed) == json.loads((EXAMPLES / "payments-v2.json").read_text())
    assert main(["examples", "no-such-policy"]) == 2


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


def test_signed_receipts_check_and_a_forged_signature_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from levin_guard.signing import Signer

    key = tmp_path / "key.pem"
    assert main(["keygen", str(key)]) == 0
    public = capsys.readouterr().out.split("public key: ")[1].strip()
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    sink = tmp_path / "receipts.jsonl"
    session = Session(MONEY_V2, sink, Signer.load(key))
    session.call("transfer_money", {"amount": 5})
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(MONEY_V2))
    assert main(["replay", str(policy), str(sink), "--public-key", public]) == 0
    other = tmp_path / "other.pem"
    main(["keygen", str(other)])
    stranger = capsys.readouterr().out.split("public key: ")[1].strip()
    assert main(["replay", str(policy), str(sink), "--public-key", stranger]) == 1
    rec = json.loads(sink.read_text())
    rec["signature"] = "00" * 64
    sink.write_text(json.dumps(rec) + "\n")
    assert main(["replay", str(policy), str(sink), "--public-key", public]) == 1
