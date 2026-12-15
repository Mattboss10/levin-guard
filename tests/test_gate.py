"""The policy gate spike. Every verdict in these tests carries a machine-checked certificate:
- a "no" (no bad sequence, no bad pair of quorums) is an LRAT proof checked by cake_lpr, a
  formally verified checker, through Levin's engine;
- a "yes" is a model checked against every clause and then replayed or counted by plain
  code that does not trust the solver;
- a gate decision is a receipt that anyone can replay from the policy alone.

Run: uv run pytest (solver tools in LEVIN_TOOLS_DIR; see README).
"""

import copy
import random
import statistics
import time

import pytest

from levin_guard.cnf import width_of
from levin_guard.policy import PolicyError, Session, decide, initial_state, replay, validate
from levin_guard.prover import analyse, certify, certify_split, decode, decode_state, encode
from levin_guard.quorum import check_intersection, reachable, round_up_quorum
from tests.policies import (
    DATA_V1,
    DATA_V2,
    IAM_V1,
    IAM_V2,
    K8S_V1,
    K8S_V2,
    MONEY_V1,
    MONEY_V2,
    SCENARIOS,
)

# The gate ---------------------------------------------------------------------------


def test_the_gate_decides_and_every_receipt_replays() -> None:
    session = Session(MONEY_V2)
    assert session.call("transfer_money", {"amount": 5}).allowed
    assert session.call("transfer_money", {"amount": 5}).allowed
    third = session.call("transfer_money", {"amount": 1})
    assert not third.allowed
    assert "rule" in third.reason
    assert not session.call("delete_database").allowed  # not in the policy: denied
    assert not session.call("transfer_money", {"amount": 500}).allowed  # out of range
    assert not session.call("transfer_money", {}).allowed  # missing argument
    assert session.state == {"spent_today": 10}
    assert replay(MONEY_V2, session.receipts) == (True, "every decision replays")


def test_a_changed_receipt_or_policy_is_caught() -> None:
    session = Session(MONEY_V2)
    session.call("transfer_money", {"amount": 5})
    session.call("transfer_money", {"amount": 5})
    forged = copy.deepcopy(session.receipts)
    forged[1]["after"] = {"spent_today": 0}  # someone hides the second transfer
    assert not replay(MONEY_V2, forged)[0]
    rehashed = copy.deepcopy(forged)
    import hashlib

    from levin_guard.policy import canonical

    body = {k: v for k, v in rehashed[1].items() if k != "hash"}
    rehashed[1]["hash"] = hashlib.sha256(canonical(body)).hexdigest()  # and fixes the hash
    ok, why = replay(MONEY_V2, rehashed)
    assert not ok
    assert "does not replay" in why
    assert not replay(MONEY_V1, session.receipts)[0]  # receipts name their policy version


def test_the_runtime_check_stops_the_call_that_would_break_an_invariant() -> None:
    session = Session(MONEY_V1)  # the version with the hole in its rules
    assert session.call("transfer_money", {"amount": 5}).allowed
    assert session.call("transfer_money", {"amount": 5}).allowed
    blocked = session.call("transfer_money", {"amount": 1})
    assert not blocked.allowed
    assert blocked.reason == "would break invariant 1"


def test_autonomy_levels_hold_per_action_and_environment() -> None:
    """examples/k8s-autonomy-v2.json: in staging the agent acts on its own; in prod it scales
    down one replica at a time and never below 2 of 4; deleting in prod is level 2 (a person
    does it), so the gate refuses it whatever the state."""
    session = Session(K8S_V2)
    assert session.call("delete_namespace_staging").allowed
    assert session.call("scale_down_prod", {"by": 1}).allowed
    assert session.call("scale_down_prod", {"by": 1}).allowed
    assert not session.call("scale_down_prod", {"by": 1}).allowed  # would leave 1 of 4
    assert session.call("scale_up_prod", {"by": 1}).allowed
    assert session.call("scale_down_prod", {"by": 1}).allowed  # room again after scaling up
    assert not session.call("scale_down_prod", {"by": 2}).allowed  # one replica at a time
    assert not session.call("delete_namespace_prod").allowed


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p["tools"]["transfer_money"]["effects"].update({"nowhere": ["const", 1]}),
        lambda p: p["tools"]["transfer_money"].update({"allow": ["le", ["arg", "nope"], ["const", 1]]}),
        lambda p: p["initial"].update({"spent_today": 5000}),
        lambda p: p["fields"].update({"x": {"kind": "text"}}),
        lambda p: p["invariants"].append(["flag", "spent_today"]),
    ],
)
def test_a_malformed_policy_is_refused(change) -> None:  # type: ignore[no-untyped-def]
    policy = copy.deepcopy(MONEY_V1)
    change(policy)
    with pytest.raises(PolicyError):
        validate(policy)


# The prover -------------------------------------------------------------------------

HOLES = [
    (MONEY_V1, 3, "transfer_money"),
    (DATA_V1, 3, "send_email"),
    (IAM_V1, 2, "grant_role"),
    (K8S_V1, 3, "scale_down_prod"),
]


@pytest.mark.parametrize(
    ("policy", "length", "last"), HOLES, ids=lambda x: getattr(x, "get", lambda k: None)("name")
)
def test_each_hole_is_found_shortest_first_and_replayed(policy, length, last) -> None:  # type: ignore[no-untyped-def]
    report = analyse(policy, 8)
    assert report["verdict"] == "hole found"
    calls = report["counterexample"]
    assert len(calls) == length
    assert calls[-1][0] == last
    *shorter, found = report["checks"]
    assert all(c.outcome == "unsat" and c.checked for c in shorter)  # nothing shorter: proved
    assert found.outcome == "sat"
    assert found.checked
    replayed = report["replay"]
    assert replayed["confirmed"]
    assert replayed["broken_after_call"] == length
    assert replayed["gate_blocks_call"] == length  # the runtime check would have stopped it


@pytest.mark.parametrize("policy", [MONEY_V2, DATA_V2, IAM_V2, K8S_V2], ids=lambda p: p["name"])
def test_each_fix_is_proved_for_any_number_of_calls(policy) -> None:  # type: ignore[no-untyped-def]
    report = analyse(policy, 8)
    assert report["verdict"] == "proved for any number of calls"
    assert all(c.outcome == "unsat" and c.checked for c in report["checks"])
    induction = report["induction"]
    assert induction.outcome == "unsat"
    assert induction.checked
    assert induction.reason == "proof verified"  # cake_lpr's verdict


@pytest.mark.parametrize("policy", [p for _, v1, v2 in SCENARIOS for p in (v1, v2)], ids=lambda p: p["name"])
def test_the_formula_agrees_with_the_gate_on_random_calls(policy) -> None:  # type: ignore[no-untyped-def]
    """The encoding is the one part not checked by a proof, so it is tested against the
    gate: random call sequences (some outside the rules or the argument ranges) are
    satisfiable exactly when the gate allows every call, and end in the gate's state."""
    rng = random.Random(policy["name"])
    tools = list(policy["tools"])
    for _ in range(25):
        calls = []
        for _ in range(rng.randint(1, 4)):
            tool = rng.choice(tools)
            bounds = policy["tools"][tool].get("args", {})
            calls.append((tool, {n: rng.randrange(2 ** width_of(m)) for n, m in bounds.items()}))
        state, allowed = initial_state(policy), True
        for tool, args in calls:
            decision = decide(policy, state, tool, args, check_invariants=False)
            allowed = allowed and decision.allowed
            state = decision.after
        enc = encode(policy, len(calls), fixed=calls)
        result = certify(enc.cnf)
        assert result.checked, result.reason
        assert (result.outcome == "sat") == allowed, calls
        if allowed:
            assert result.model is not None
            assert decode(enc, result.model) == calls
            assert decode_state(policy, enc, result.model, len(calls)) == state


def test_levins_split_and_checked_join_give_the_same_answers() -> None:
    proved = certify_split(encode(MONEY_V2, 8).cnf, depth=3)
    assert proved["outcome"] == "unsat"
    assert proved["pieces"] >= 4
    found = certify_split(encode(MONEY_V1, 3).cnf, depth=2)
    assert found["outcome"] == "sat"


# Quorums ----------------------------------------------------------------------------


def test_rounding_up_half_is_not_enough_for_even_groups() -> None:
    four = check_intersection(4, round_up_quorum(4, 0.5))  # 2 of 4
    assert not four.safe
    assert four.certificate.checked
    assert four.example is not None
    assert four.example["shared"] == []
    assert check_intersection(4, 3).safe  # more than half: always overlap (proof checked)
    assert check_intersection(5, round_up_quorum(5, 0.5)).safe  # 3 of 5
    assert not check_intersection(10, round_up_quorum(10, 0.5)).safe  # 5 of 10
    assert check_intersection(10, 6).safe


@pytest.mark.parametrize("f", [1, 2, 3])
def test_with_f_liars_3f_plus_1_members_and_quorums_of_2f_plus_1_work(f: int) -> None:
    n = 3 * f + 1
    good = check_intersection(n, 2 * f + 1, f)
    assert good.safe
    assert good.certificate.reason == "proof verified"
    assert reachable(n, 2 * f + 1, f)
    assert round_up_quorum(n, 2 / 3) == 2 * f + 1  # two-thirds rounded up gives the same
    bad = check_intersection(n, 2 * f, f)
    assert not bad.safe
    assert bad.certificate.checked
    assert bad.example is not None


def test_six_members_cannot_tolerate_two_liars() -> None:
    """Every group size is either unsafe (two quorums can meet only in liars) or can be
    blocked when the two liars stay silent."""
    for q in range(1, 7):
        assert not (check_intersection(6, q, 2).safe and reachable(6, q, 2)), q


# Speed ------------------------------------------------------------------------------


def test_a_gate_decision_takes_microseconds() -> None:
    session = Session(MONEY_V2)
    times = []
    for i in range(2000):
        started = time.perf_counter()
        decide(session.policy, {"spent_today": i % 10}, "transfer_money", {"amount": 1})
        times.append(time.perf_counter() - started)
    assert statistics.median(times) < 0.001  # generous: under a millisecond in Python


# MCP ------------------------------------------------------------------------------------


def test_the_gate_works_as_an_mcp_proxy(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """A real MCP client talks to the proxy; the proxy forwards to a real MCP tool server only
    the calls the gate allows, hides tools the policy does not name, and writes receipts."""
    import anyio
    from mcp import Client
    from mcp.server.mcpserver import MCPServer

    from levin_guard.policy import read_receipts
    from levin_guard.proxy import gate_server

    bank = MCPServer(name="bank")
    ledger: list[object] = []

    @bank.tool()
    def transfer_money(amount: int) -> str:
        ledger.append(amount)
        return f"sent {amount}"

    @bank.tool()
    def get_balance() -> str:
        return "balance: fine"

    @bank.tool()
    def close_account() -> str:  # not in the policy
        ledger.append("closed")
        return "closed"

    sink = tmp_path / "receipts"

    async def main() -> tuple[set[str], list[object]]:
        async with Client(bank) as upstream:
            proxy, _ = gate_server(MONEY_V2, upstream, sink)
            async with Client(proxy) as client:
                names = {tool.name for tool in (await client.list_tools()).tools}
                results = [
                    await client.call_tool("transfer_money", {"amount": 5}),
                    await client.call_tool("transfer_money", {"amount": 5}),
                    await client.call_tool("transfer_money", {"amount": 1}),
                    await client.call_tool("close_account", {}),
                    await client.call_tool("get_balance", {}),
                ]
                return names, results

    names, results = anyio.run(main)

    def text(result: object) -> str:
        return "".join(getattr(c, "text", "") for c in getattr(result, "content", []))

    assert names == {"transfer_money", "get_balance"}  # close_account is hidden
    assert [getattr(r, "is_error", False) for r in results] == [False, False, True, True, False]
    assert "denied by policy" in text(results[2])
    assert text(results[4]) == "balance: fine"
    assert ledger == [5, 5]  # denied calls never reached the bank
    (only,) = sink.glob("*.jsonl")  # one agent session, one receipt file
    assert replay(MONEY_V2, read_receipts(only)) == (True, "every decision replays")
