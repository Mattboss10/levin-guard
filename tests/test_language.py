"""Richer policies: text values from fixed lists, time windows from the call's context, and
per-target counters, checked by the gate and the prover through the same core format."""

import json
from datetime import UTC, datetime
from pathlib import Path

from levin_guard.language import clock_context, normalize
from levin_guard.policy import Session, replay
from levin_guard.prover import analyse
from tests.policies import EXAMPLES

V1 = json.loads((EXAMPLES / "payouts-v1.json").read_text())
V2 = json.loads((EXAMPLES / "payouts-v2.json").read_text())
OPEN = {"hour": 10, "weekday": 1}


def test_a_per_payee_counter_becomes_one_core_tool_per_payee() -> None:
    core = normalize(V1)
    assert {"pay@payee=alice", "pay@payee=bob", "pay@payee=carol", "email_receipt"} == set(core["tools"])
    assert "paid_to@carol" in core["fields"]
    assert len(core["invariants"]) == 4  # one per payee, plus the day's total


def test_the_gate_applies_lists_time_windows_and_per_payee_limits() -> None:
    s = Session(V2)
    assert s.call("pay", {"payee": "alice", "amount": 20}, OPEN).allowed
    assert not s.call("pay", {"payee": "alice", "amount": 1}, OPEN).allowed  # alice's limit
    assert s.call("pay", {"payee": "bob", "amount": 20}, OPEN).allowed  # bob has his own
    assert not s.call("pay", {"payee": "carol", "amount": 20}, OPEN).allowed  # the day's 50
    assert not s.call("pay", {"payee": "dave", "amount": 1}, OPEN).allowed  # not in the list
    assert not s.call("pay", {"payee": "carol", "amount": 1}, {"hour": 22, "weekday": 1}).allowed
    assert not s.call("pay", {"payee": "carol", "amount": 1}, {"hour": 10, "weekday": 6}).allowed
    assert s.call("email_receipt", {"to": "partner.com"}, OPEN).allowed
    assert not s.call("email_receipt", {"to": "gmail.com"}, OPEN).allowed
    assert replay(V2, s.receipts) == (True, "every decision replays")  # context is recorded


def test_the_clock_fills_in_the_context() -> None:
    assert clock_context(V1, datetime(2026, 12, 7, 15, 30, tzinfo=UTC)) == {"hour": 15, "weekday": 0}


def test_the_prover_finds_the_hole_across_payees_and_proves_the_fix() -> None:
    report = analyse(V1, 6)
    assert report["verdict"] == "hole found"
    payees = {args["payee"] for tool, args in report["readable"] if tool == "pay"}
    assert len(payees) == 3  # three payees, each within their limit, together over 50
    assert report["replay"]["confirmed"]
    fixed = analyse(V2, 6)
    assert fixed["verdict"] == "proved for any number of calls"
    assert fixed["induction"].checked


def test_path_classes_resolve_before_matching(tmp_path: Path) -> None:
    from levin_guard.language import classify_path

    (tmp_path / "drafts").mkdir()
    (tmp_path / "secrets").mkdir()
    (tmp_path / "drafts" / "link").symlink_to(tmp_path / "secrets")
    kind = {
        "path": {"drafts": [f"{tmp_path}/drafts"], "secrets": [f"{tmp_path}/secrets"]},
        "root": str(tmp_path),
    }
    assert classify_path(kind, "drafts/a.txt") == "drafts"
    assert classify_path(kind, f"{tmp_path}/drafts") == "drafts"
    assert classify_path(kind, "drafts/../secrets/k") == "secrets"  # normalized first
    assert classify_path(kind, "drafts/link/k") == "secrets"  # links followed
    assert classify_path(kind, f"{tmp_path}/draftsX/a") is None  # a folder, not a prefix
    assert classify_path(kind, "/etc/passwd") is None
    for bad in ("", 7, None, ["drafts/a"], "drafts/\0a"):
        assert classify_path(kind, bad) is None
    plain = {**kind, "resolve": False}
    assert classify_path(plain, "drafts/link/k") == "drafts"  # as written, when asked


def test_free_text_is_never_reasoned_about_and_may_be_left_out() -> None:
    from levin_guard.language import core_call

    policy = json.loads((EXAMPLES / "files-v2.json").read_text())
    tool, args = core_call(policy, "write_file", {"path": "/work/drafts/a", "content": "anything"})
    assert (tool, args) == ("write_file", {"path": 1})
    assert core_call(policy, "read_text_file", {"path": "/work/docs/a"})[1] == {"path": 0}
    session = Session(policy)
    assert session.call("read_text_file", {"path": "/work/docs/a", "tail": 3}).allowed
    assert not session.call("read_text_file", {"path": "/work/docs/a", "other": 1}).allowed  # undeclared


def test_refusals_are_explained_in_the_policy_s_own_words() -> None:
    from levin_guard.language import explain

    assert explain(V2, "pay", {"payee": "mallory", "amount": 5}) == "payee must be one of: alice, bob, carol"
    money = json.loads((EXAMPLES / "payments-v1.json").read_text())
    session = Session(money)
    reasons = [session.call("transfer_money", {"amount": a}).reason for a in (4, 5, 4)]
    assert reasons[-1] == "would break invariant 1"  # the receipt keeps the gate's exact words
    assert explain(money, "transfer_money", {"amount": 4}, reasons[-1]) == (
        "the goal it would break: spent_today <= 10"
    )
    github = json.loads((EXAMPLES / "github-v2.json").read_text())
    session = Session(github)
    session.call("get_file_contents", {"owner": "acme", "repo": "roadmap", "path": "plans.md"})
    comment = {"owner": "acme", "repo": "website", "issue_number": 1, "body": "..."}
    reason = session.call("add_issue_comment", comment).reason
    assert explain(github, "add_issue_comment", comment, reason) == (
        "the rule it fails: not (read_private and repo in website)"
    )
