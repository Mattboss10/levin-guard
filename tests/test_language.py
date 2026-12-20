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


MONEY = {
    "name": "decimals and defaults",
    "enums": {"payee": ["a", "b"], "payee_or_keep": [None, "a", "b"]},
    "fields": {"sent": {"kind": "int", "max": 1000000}},
    "initial": {"sent": 0},
    "tools": {
        "pay": {
            "args": {
                "to": {"enum": "payee"},
                "amount": {"decimal": 2, "max": 1000000},
                "memo": {"text": "any"},
            },
            "allow": ["le", ["add", ["state", "sent"], ["arg", "amount"]], ["const", 25000]],
            "effects": {"sent": ["add", ["state", "sent"], ["arg", "amount"]]},
        },
        "update": {
            "args": {
                "id": {"text": "any"},
                "to": {"enum": "payee_or_keep", "default": None},
                "amount": {"decimal": 2, "max": 1000000, "default": 0},
            },
            "allow": ["le", ["arg", "amount"], ["const", 25000]],
        },
        "reset_password": {"args": {"password": {"text": "any"}}, "allow": ["false"]},
    },
    "invariants": [["le", ["state", "sent"], ["const", 25000]]],
}


def test_decimal_amounts_are_counted_exactly_in_their_smallest_unit() -> None:
    from levin_guard.language import core_call, scaled

    assert [scaled(v, 2) for v in (98.7, 0.01, 12, -1, 98.705, True, "5", float("nan"))] == [
        9870,
        1,
        1200,
        -100,
        -1,
        -1,
        -1,
        -1,
    ]
    assert core_call(MONEY, "pay", {"to": "a", "amount": 98.7, "memo": "x"})[1] == {"to": 0, "amount": 9870}
    s = Session(MONEY)
    assert s.call("pay", {"to": "a", "amount": 98.7}).allowed
    assert not s.call("pay", {"to": "a", "amount": 0.005}).allowed  # a third decimal place
    assert not s.call("pay", {"to": "b", "amount": "150"}).allowed  # not a number
    assert s.call("pay", {"to": "b", "amount": 150.3}).allowed  # 98.70 + 150.30 = 249.00 of 250.00
    assert not s.call("pay", {"to": "b", "amount": 1.01}).allowed  # one cent too many in total
    ok, why = replay(MONEY, s.receipts)
    assert ok, why


def test_a_left_out_argument_takes_its_declared_default() -> None:
    from levin_guard.language import core_call

    assert core_call(MONEY, "update", {"id": 7})[1] == {"to": 0, "amount": 0}
    assert core_call(MONEY, "update", {"id": 7, "to": None, "amount": 12})[1] == {"to": 0, "amount": 1200}
    s = Session(MONEY)
    assert s.call("update", {"id": 7, "amount": 12}).allowed  # recipient kept
    assert s.call("update", {"id": 7, "to": "b"}).allowed
    assert not s.call("update", {"id": 7, "to": "mallory"}).allowed


def test_defaults_and_decimals_are_checked_when_the_policy_is_read() -> None:
    import copy

    import pytest

    from levin_guard.policy import PolicyError

    for broken in (
        {"enum": "payee", "default": "mallory"},  # not one of the values
        {"decimal": 2, "max": 100, "default": 5},  # 500 hundredths: over the max
        {"decimal": 9, "max": 100},  # too many places
        {"text": "any", "default": "x"},  # free text may be left out already
    ):
        policy = copy.deepcopy(MONEY)
        policy["tools"]["pay"]["args"]["to"] = broken
        with pytest.raises(PolicyError):
            normalize(policy)


def test_decimal_refusals_and_tools_never_allowed_are_explained() -> None:
    from levin_guard.language import explain

    assert explain(MONEY, "pay", {"to": "a", "amount": 0.005}) == (
        "amount must be a number from 0 to 10000.00 with at most 2 decimal places"
    )
    reason = Session(MONEY).call("reset_password", {"password": "x"}).reason
    assert explain(MONEY, "reset_password", {"password": "x"}, reason) == (
        "reset_password is never allowed through the gate by this policy; it stays with a person"
    )


def test_the_prover_reads_decimals_and_shows_counterexamples_in_them() -> None:
    import pytest

    from levin_guard.core.sandbox import tool_path

    try:
        tool_path("cadical")
    except FileNotFoundError:
        pytest.skip("needs the pinned solver (levin-guard install-solvers)")
    loose = json.loads(json.dumps(MONEY))
    loose["tools"]["pay"]["allow"] = ["le", ["arg", "amount"], ["const", 25000]]  # forgets the total
    report = analyse(loose, 4)
    assert report["verdict"] == "hole found"
    amounts = [args["amount"] for tool, args in report["readable"] if tool == "pay"]
    assert all(isinstance(a, float) and 0 <= a <= 250 for a in amounts) and sum(amounts) > 250
    assert analyse(MONEY, 4)["verdict"] == "proved for any number of calls"


MAIL = {
    "name": "lists of values",
    "enums": {"people": ["ann@x.org", "bob@x.org", "cy@x.org"]},
    "fields": {"sent": {"kind": "int", "max": 100}},
    "initial": {"sent": 0},
    "tools": {
        "send": {
            "args": {
                "to": {"enum": "people", "many": True},
                "cc": {"enum": "people", "many": True, "default": []},
                "body": {"text": "any"},
            },
            "allow": ["le", ["add", ["state", "sent"], ["const", 1]], ["const", 2]],
            "effects": {"sent": ["add", ["state", "sent"], ["const", 1]]},
        }
    },
    "invariants": [["le", ["state", "sent"], ["const", 2]]],
}


def test_a_list_argument_is_a_set_of_known_values() -> None:
    from levin_guard.language import core_call, surface_call

    assert core_call(MAIL, "send", {"to": ["ann@x.org", "cy@x.org"], "body": "hi"})[1] == {"to": 5, "cc": 0}
    assert core_call(MAIL, "send", {"to": ["bob@x.org", "bob@x.org"], "cc": None})[1] == {"to": 2, "cc": 0}
    assert core_call(MAIL, "send", {"to": ["ann@x.org", "eve@evil.com"]})[1]["to"] == -1
    assert core_call(MAIL, "send", {"to": "ann@x.org"})[1]["to"] == -1  # one value, not a list
    assert surface_call(MAIL, "send", {"to": 5, "cc": 0}) == (
        "send",
        {"to": ["ann@x.org", "cy@x.org"], "cc": []},
    )
    s = Session(MAIL)
    assert s.call("send", {"to": ["ann@x.org"], "body": "hi"}).allowed  # cc left out: no one
    assert not s.call("send", {"to": ["ann@x.org"], "cc": ["eve@evil.com"], "body": "hi"}).allowed
    assert s.call("send", {"to": ["bob@x.org", "cy@x.org"], "cc": ["ann@x.org"], "body": "hi"}).allowed
    assert not s.call("send", {"to": ["ann@x.org"], "body": "hi"}).allowed  # a third email
    ok, why = replay(MAIL, s.receipts)
    assert ok, why


def test_list_arguments_are_checked_when_the_policy_is_read() -> None:
    import copy

    import pytest

    from levin_guard.policy import PolicyError

    for broken in (
        {"enum": "people", "many": "yes"},
        {"enum": "nobody", "many": True},
        {"enum": "people", "many": True, "default": ["eve@evil.com"]},
        {"enum": "people", "many": True, "default": "ann@x.org"},
    ):
        policy = copy.deepcopy(MAIL)
        policy["tools"]["send"]["args"]["cc"] = broken
        with pytest.raises(PolicyError):
            normalize(policy)
    policy = copy.deepcopy(MAIL)
    policy["tools"]["send"]["allow"] = ["is", ["arg", "to"], "ann@x.org"]  # one value of a set: unsupported
    with pytest.raises(PolicyError):
        normalize(policy)


def test_list_refusals_name_the_values_outside_the_list() -> None:
    from levin_guard.language import explain

    assert explain(MAIL, "send", {"to": ["ann@x.org", "eve@evil.com"], "body": "x"}) == (
        "to may only hold values of 'people'; not: eve@evil.com"
    )
    assert explain(MAIL, "send", {"to": "eve@evil.com"}) == "to must be a list of values of 'people'"
    assert explain(MAIL, "send", {"to": ["ann@x.org"], "cc": None}) is None  # null is no one: allowed


def test_the_prover_reads_list_arguments() -> None:
    import pytest

    from levin_guard.core.sandbox import tool_path

    try:
        tool_path("cadical")
    except FileNotFoundError:
        pytest.skip("needs the pinned solver (levin-guard install-solvers)")
    assert analyse(MAIL, 4)["verdict"] == "proved for any number of calls"
    loose = json.loads(json.dumps(MAIL))
    del loose["tools"]["send"]["allow"]  # forgets the limit
    report = analyse(loose, 4)
    assert report["verdict"] == "hole found"
    sends = [args for tool, args in report["readable"] if tool == "send"]
    assert len(sends) == 3 and all(set(a["to"]) <= set(MAIL["enums"]["people"]) for a in sends)
