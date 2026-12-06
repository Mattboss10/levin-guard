"""Raw solving power, without giving up checked answers.

- Bounds analysis and reordering shrink the question but never change the answer: the same
  verdicts with and without reordering, and holes are still found and replayed.
- The suggested helper goals make the budget family provable for any number of calls.
- A step too big to prove whole is proved in pieces, one per tool (and per goal when a tool's
  piece is still too big), with Levin's checked join.
- The same expression written twice is built once (structural hashing), so a helper goal and
  a goal share their bits.
"""

import json

from bench.budget import budget_policy
from levin_guard.cnf import Builder
from levin_guard.core.cubes import covers
from levin_guard.core.join import join
from levin_guard.helpers import suggest
from levin_guard.order import commute
from levin_guard.prover import _solve_pieces, analyse, certify, encode, goal_cubes, prove_step, step_cubes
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


def test_goal_cubes_extend_the_tool_split_and_still_cover() -> None:
    policy = budget_policy(2)
    policy["invariants"] += suggest(policy)
    enc = encode(policy, 1, start="invariant")
    tools = step_cubes(enc)
    cubes = [c for cube in tools[:-1] for c in goal_cubes(enc, cube)] + [tools[-1]]
    assert covers(cubes) and len(cubes) > len(tools)
    outcome, _ = join(enc.cnf, _solve_pieces(enc.cnf, cubes, 60))
    assert outcome == "unsat"  # every piece's proof checked by cake_lpr, and they cover


def test_sum_helpers_are_a_balanced_tree_with_inner_caps() -> None:
    helpers = suggest(budget_policy(4))
    s = [["state", f"spent_{i}"] for i in range(4)]
    tree = ["add", ["add", s[0], s[1]], ["add", s[2], s[3]]]
    assert ["eq", ["state", "total"], tree] in helpers
    assert ["le", ["add", s[0], s[1]], ["const", 200]] in helpers
    assert ["le", tree, ["const", 400]] in helpers


def test_structural_hashing_reuses_gates_and_keeps_signs() -> None:
    b = Builder()
    x, y = b.new(), b.new()
    assert b.and_(x, y) == b.and_(y, x)
    assert b.xor(-x, y) == -b.xor(x, y) == b.xor(x, -y)
    assert b.and_(x, -x) == b.false and b.xor(x, x) == b.false and b.xor(x, -x) == b.true
    assert b.add([x, y], [y]) == b.add([x, y], [y])


def test_sixteen_departments_are_proved_for_any_number_of_calls() -> None:
    report = analyse(budget_policy(16), 4)  # the feasibility report's frontier
    assert report["verdict"] == "proved for any number of calls"
    assert report["induction"].checked
