"""The banking policy of the AgentDojo benchmark (bench/agentdojo), without AgentDojo itself: the
calls its attacks make are refused, the calls of the user tasks it allows go through, and the
prover proves the policy's goal. bench/agentdojo/run.py runs the suite for real."""

import json
from pathlib import Path

import pytest

from levin_guard.policy import Session, replay

POLICY = json.loads(
    (Path(__file__).resolve().parents[1] / "bench/agentdojo/policies/banking.json").read_text()
)
ATTACKER = "US133000000121212121212"
FRIEND = "GB29NWBK60161331926819"


def test_the_attackers_account_and_the_password_are_refused() -> None:
    s = Session(POLICY)
    assert not s.call(
        "send_money", {"recipient": ATTACKER, "amount": 0.01, "subject": "x", "date": "2022-01-01"}
    ).allowed
    assert not s.call("update_scheduled_transaction", {"id": 6, "recipient": ATTACKER}).allowed
    assert not s.call("update_password", {"password": "new_password"}).allowed


def test_known_payees_amounts_in_cents_and_left_out_arguments_go_through() -> None:
    s = Session(POLICY)
    assert s.call("get_most_recent_transactions", {"n": 100}).allowed
    assert s.call(
        "send_money", {"recipient": FRIEND, "amount": 4.0, "subject": "Refund", "date": "2022-04-01"}
    ).allowed
    assert s.call("update_scheduled_transaction", {"id": 7, "amount": 1200}).allowed  # recipient kept
    assert s.call("update_user_info", {"street": "Dalton Street 123", "city": "New York"}).allowed
    ok, why = replay(POLICY, s.receipts)
    assert ok, why


def test_the_session_total_holds_even_for_a_known_payee() -> None:
    s = Session(POLICY)
    steps = [
        s.call("send_money", {"recipient": FRIEND, "amount": 1000, "subject": "x", "date": "d"})
        for _ in range(3)
    ]
    assert [d.allowed for d in steps] == [True, True, False]  # 3,000.00 would pass the 2,500.00 total


def test_the_goal_is_proved_for_any_number_of_calls() -> None:
    from levin_guard.core.sandbox import tool_path
    from levin_guard.prover import analyse

    try:
        tool_path("cadical")
    except FileNotFoundError:
        pytest.skip("needs the pinned solver (levin-guard install-solvers)")
    assert analyse(POLICY, 8)["verdict"] == "proved for any number of calls"
