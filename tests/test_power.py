"""Raw solving power, without giving up checked answers.

- Bounds analysis and reordering shrink the question but never change the answer: the same
  verdicts with and without reordering, and holes are still found and replayed.
- The suggested helper goals make the budget family provable for any number of calls.
- A step too big to prove whole is proved in pieces, one per tool, with Levin's checked join.
"""

import json

from bench.budget import budget_policy
from levin_guard.core.cubes import covers
from levin_guard.helpers import suggest
from levin_guard.order import commute
from levin_guard.prover import analyse, certify, encode, prove_step, step_cubes
from tests.policies import EXAMPLES, MONEY_V1


def test_reordering_never_changes_the_answer() -> None:
    for n, k in ((2, 4), (3, 3)):
        policy = budget_policy(n)
        policy["invariants"] = [["le", ["state", "total"], ["const", 150]]]  # breakable
        with_order = certify(encode(policy, k).cnf)
        without = certify(encode(policy, k, reorder=False).cnf)
        assert with_order.checked and without.checked
        assert with_order.outcome == without.outcome
    report = analyse(MONEY_V1, 5)  # a hole is still found, and replayed
    assert report["verdict"] == "hole found" and report["replay"]["confirmed"]


def test_commuting_is_decided_from_the_policy() -> None:
    policy = budget_policy(2)
    assert commute(policy, "pay_0", "pay_1")
    data = json.loads((EXAMPLES / "support-data-v2.json").read_text())
    assert not commute(data, "read_customer_db", "send_email")  # order matters there


def test_helper_goals_are_suggested_and_prove_the_budget_for_any_length() -> None:
    policy = budget_policy(3)
    helpers = suggest(policy)
    assert ["le", ["state", "spent_1"], ["const", 100]] in helpers
    assert any(h[0] == "eq" and h[1] == ["state", "total"] for h in helpers)
    report = analyse(policy, 4)
    assert report["verdict"] == "proved for any number of calls"
    assert report["helpers"] == [h for h in helpers if h not in policy["invariants"]]
    assert report["induction"].checked


def test_the_step_cubes_cover_every_case_and_the_split_proof_checks() -> None:
    policy = budget_policy(2)
    policy["invariants"] += suggest(policy)
    enc = encode(policy, 1, start="invariant")
    assert covers(step_cubes(enc))
    step = prove_step(policy)
    assert step.outcome == "unsat"
    assert step.checked
