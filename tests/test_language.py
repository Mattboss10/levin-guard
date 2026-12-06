"""Richer policies: text values from fixed lists, time windows from the call's context, and
per-target counters, checked by the gate and the prover through the same core format."""

import json
from datetime import UTC, datetime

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
