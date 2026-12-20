"""The prover: can any sequence of calls that the rules allow break an invariant?

`encode` turns a policy and a number of steps into a CNF formula that is satisfiable exactly
when some sequence of at most `steps` calls, each allowed by the company's rules (the gate
without its runtime invariant check), reaches a state that breaks an invariant.
- Satisfiable: the model is a counterexample. It is decoded into tool calls and replayed
  through the gate, so the claim is checked by running it.
- Unsatisfiable: CaDiCaL's LRAT proof is checked by cake_lpr, a formally verified checker,
  through Levin's engine (certus). Nothing the solver says is taken on trust.

`encode(..., start="invariant")` asks the question for one call from any state in which the
invariants hold. Unsatisfiable there means the invariants hold after any number of calls,
not only up to a bound (proof by induction, with the initial state checked directly).

`certify_split` solves the same formula in pieces with Levin's split and checked join:
every piece's proof is checked and the pieces must cover every case.
"""

import os
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Literal

from levin_guard.bounds import initial_bounds, next_bounds
from levin_guard.cnf import BV, Builder, Lit, bv_value, lit_value, truth, width_of
from levin_guard.core.answer import Answer, AnswerKind, model_answer, verify_answer
from levin_guard.core.cubes import split, with_cube
from levin_guard.core.dimacs import CNF
from levin_guard.core.join import join
from levin_guard.core.lrat import DEFAULT_LRAT_LIMITS, check_lrat
from levin_guard.core.sandbox import SandboxUnavailable
from levin_guard.core.sat_model import check_model
from levin_guard.core.solvers import Status, run_cadical_lrat
from levin_guard.helpers import suggest
from levin_guard.order import commuting_pairs
from levin_guard.policy import Policy, decide, eval_cond, holds, initial_state, validate

Start = Literal["initial", "invariant"]


@dataclass
class Encoded:
    cnf: CNF
    steps: list[dict[str, Any]] = field(default_factory=list)
    states: list[dict[str, Any]] = field(default_factory=list)
    goals: list[Lit] = field(default_factory=list)  # each invariant after the last step


def _width(spec: Mapping[str, Any]) -> int:
    return width_of(spec["max"]) if spec["kind"] == "int" else 1


def _expr(b: Builder, e: Sequence[Any], state: Mapping[str, Any], args: Mapping[str, BV]) -> BV:
    op = e[0]
    if op == "const":
        return b.const(int(e[1]), width_of(int(e[1])))
    if op == "state":
        return list(state[e[1]])
    if op == "arg":
        return list(args[e[1]])
    if op == "add":
        return b.add(_expr(b, e[1], state, args), _expr(b, e[2], state, args))
    raise ValueError(f"unknown expression {op!r}")


def _cond(b: Builder, c: Sequence[Any], state: Mapping[str, Any], args: Mapping[str, BV]) -> Lit:
    op = c[0]
    if op == "true":
        return b.true
    if op == "false":
        return b.false
    if op == "flag":
        return int(state[c[1]])
    if op == "not":
        return -_cond(b, c[1], state, args)
    if op == "and":
        return b.and_(*[_cond(b, x, state, args) for x in c[1:]])
    if op == "or":
        return b.or_(*[_cond(b, x, state, args) for x in c[1:]])
    if op == "le":
        return b.ule(_expr(b, c[1], state, args), _expr(b, c[2], state, args))
    if op == "eq":
        return b.eq(_expr(b, c[1], state, args), _expr(b, c[2], state, args))
    raise ValueError(f"unknown condition {op!r}")


def _invariants(b: Builder, policy: Policy, state: Mapping[str, Any]) -> Lit:
    return b.and_(*[_cond(b, c, state, {}) for c in policy.get("invariants", [])])


def encode(
    policy: Policy,
    steps: int,
    start: Start = "initial",
    fixed: Sequence[tuple[str, Mapping[str, int]]] | None = None,
    reorder: bool = True,
) -> Encoded:
    """The formula described above. With `fixed`, the calls are given instead of asked
    for and no invariant needs to break: satisfiable exactly when the rules allow every one
    of them (used to test the encoding against the gate)."""
    validate(policy)
    b = Builder()
    fields = policy["fields"]
    bounds = initial_bounds(policy, start)
    state: dict[str, Any] = {}
    for name, spec in fields.items():
        if start == "initial":
            value = policy["initial"][name]
            state[name] = (
                b.const(value, width_of(value)) if spec["kind"] == "int" else (b.true if value else b.false)
            )
        elif spec["kind"] == "int":
            # Sized to the bound the invariants allow; values above it break an invariant anyway.
            state[name] = b.bv(width_of(bounds[name]))
            b.clause(b.ule(state[name], b.const(spec["max"], width_of(spec["max"]))))
        else:
            state[name] = b.new()
    if start == "invariant":
        b.clause(_invariants(b, policy, state))
    states = [state]
    enc = Encoded(CNF(0, ()))
    pairs = commuting_pairs(policy) if start == "initial" and reorder else set()
    for _ in range(steps):
        now = states[-1]
        after = dict(now)
        bounds = next_bounds(policy, bounds)
        sel: dict[str, Lit] = {}
        arg_bits: dict[str, dict[str, BV]] = {}
        for tool, spec in policy["tools"].items():
            sel[tool] = b.new()
            bits = {}
            for name, bound in spec.get("args", {}).items():
                bits[name] = b.bv(width_of(bound))
                b.clause(b.ule(bits[name], b.const(bound, width_of(bound))))
            arg_bits[tool] = bits
            ok = [_cond(b, spec.get("allow", ["true"]), now, bits)]
            new: dict[str, Any] = {}
            for target, value in spec.get("effects", {}).items():
                fspec = fields[target]
                if fspec["kind"] == "int":
                    result = _expr(b, value, now, bits)
                    ok.append(b.ule(result, b.const(fspec["max"], width_of(fspec["max"]))))
                    w = width_of(bounds[target])
                    new[target] = (result + [b.false] * w)[:w]  # exact whenever allowed (bounds.py)
                else:
                    new[target] = _cond(b, value, now, bits)
            b.clause(-sel[tool], b.and_(*ok))
            for target, value in new.items():
                if fields[target]["kind"] == "int":
                    after[target] = b.mux(sel[tool], value, after[target])
                else:
                    after[target] = b.ite(sel[tool], value, after[target])
        idle = b.new()
        b.exactly_one([*sel.values(), idle])
        if fixed is None and enc.steps:
            last = enc.steps[-1]
            # Calls in a fixed order where order cannot matter (order.py), idle steps last.
            b.clause(-last["idle"], idle)
            for first, second in pairs:
                b.clause(-last["sel"][second], -sel[first])
        enc.steps.append({"sel": sel, "idle": idle, "args": arg_bits})
        states.append(after)
    enc.states = states
    if fixed is None:
        checked = states[1:] if start == "initial" else states[-1:]
        enc.goals = [_cond(b, c, states[-1], {}) for c in policy.get("invariants", [])]
        b.clause(*[-_invariants(b, policy, s) for s in checked])
    else:
        for step, (tool, args) in zip(enc.steps, fixed, strict=True):
            b.clause(step["sel"][tool])
            for name, bits in step["args"][tool].items():
                for i, bit in enumerate(bits):
                    b.clause(bit if args[name] >> i & 1 else -bit)
    enc.cnf = b.cnf()
    return enc


def decode_state(policy: Policy, enc: Encoded, model: Sequence[int], index: int) -> dict[str, int | bool]:
    values = truth(model)
    state: dict[str, int | bool] = {}
    for name, spec in policy["fields"].items():
        bits = enc.states[index][name]
        state[name] = bv_value(values, bits) if spec["kind"] == "int" else lit_value(values, bits)
    return state


def decode(enc: Encoded, model: Sequence[int]) -> list[tuple[str, dict[str, int]]]:
    values = truth(model)
    calls = []
    for step in enc.steps:
        if lit_value(values, step["idle"]):
            continue
        for tool, lit in step["sel"].items():
            if lit_value(values, lit):
                args = {n: bv_value(values, bits) for n, bits in step["args"][tool].items()}
                calls.append((tool, args))
                break
    return calls


@dataclass(frozen=True)
class Certified:
    outcome: Literal["sat", "unsat", "unknown"]
    checked: bool  # the certificate (model or LRAT proof) was verified
    reason: str
    variables: int
    clauses: int
    solve_seconds: float
    check_seconds: float
    proof_bytes: int = 0
    model: tuple[int, ...] | None = None
    tools_started: bool = True  # False: a solver or checker could not start (not_started)


def certify(cnf: CNF, seconds: float = 300) -> Certified:
    """Solve, then check the answer: a model against every clause, a proof with cake_lpr.
    A solver or checker that could not start gives "unknown" with the reason: the tool never
    ran, so nothing was answered or checked (sandbox.SandboxUnavailable)."""
    started = time.perf_counter()
    size = (cnf.num_vars, len(cnf.clauses))
    try:
        result = run_cadical_lrat(cnf, seconds, DEFAULT_LRAT_LIMITS.max_proof_bytes)
    except SandboxUnavailable as e:
        seconds_spent = time.perf_counter() - started
        return Certified(
            "unknown", False, not_started("solver", e), *size, seconds_spent, 0.0, tools_started=False
        )
    solved = time.perf_counter()
    if result.status is Status.SAT and result.model is not None:
        verdict = check_model(cnf, result.model)
        done = time.perf_counter()
        return Certified(
            "sat",
            verdict.ok,
            verdict.reason,
            *size,
            solved - started,
            done - solved,
            model=result.model,
        )
    if result.status is Status.UNSAT and result.proof is not None:
        try:
            verdict = check_lrat(cnf, result.proof)
        except SandboxUnavailable as e:
            return Certified(
                "unknown",
                False,
                not_started("proof checker", e),
                *size,
                solved - started,
                time.perf_counter() - solved,
                proof_bytes=len(result.proof),
                tools_started=False,
            )
        done = time.perf_counter()
        return Certified(
            "unsat",
            verdict.ok,
            verdict.reason,
            *size,
            solved - started,
            done - solved,
            proof_bytes=len(result.proof),
        )
    return Certified("unknown", False, "no answer in time", *size, solved - started, 0.0)


def not_started(tool: str, error: SandboxUnavailable) -> str:
    """The reason given when a tool's sandbox did not start: a fault of this machine, never
    a judgement on the policy or the proof."""
    return f"the {tool} could not start on this machine, so nothing was decided ({error})"


def replay_counterexample(policy: Policy, calls: Sequence[tuple[str, Mapping[str, int]]]) -> dict[str, Any]:
    """Run a counterexample through the gate twice: rules only (every call must be allowed
    and an invariant must break), then the full gate (which must stop it)."""
    from levin_guard.language import render

    state = initial_state(policy)
    broken_at = None
    broken_goals: list[str] = []
    for index, (tool, args) in enumerate(calls):
        decision = decide(policy, state, tool, dict(args), check_invariants=False)
        if not decision.allowed:
            return {"confirmed": False, "why": f"call {index + 1} is denied: {decision.reason}"}
        state = decision.after
        if broken_at is None and not holds(policy, state):
            broken_at = index + 1
            broken_goals = [render(c) for c in policy.get("invariants", []) if not eval_cond(c, state, {})]
    if broken_at is None:
        return {"confirmed": False, "why": "no invariant breaks"}
    state = initial_state(policy)
    blocked_at = None
    for index, (tool, args) in enumerate(calls):
        decision = decide(policy, state, tool, dict(args))
        if not decision.allowed:
            blocked_at = index + 1
            break
        state = decision.after
    return {
        "confirmed": True,
        "broken_after_call": broken_at,
        "gate_blocks_call": blocked_at,
        "broken_goals": broken_goals,
    }


def analyse(policy: Policy, steps: int) -> dict[str, Any]:
    """The prover's report on one policy: a bounded check from the initial state and, if
    that finds nothing, a check by induction for sequences of any length. Richer policies
    (language.py) are checked in their core form; counterexamples are shown as written."""
    from levin_guard.language import is_extended, normalize, render, surface_calls

    source = policy
    if is_extended(policy):
        policy = normalize(policy)
    validate(policy)
    if not holds(policy, initial_state(policy)):
        return {"policy": policy["name"], "verdict": "the initial state breaks an invariant"}
    report: dict[str, Any] = {
        "policy": policy["name"],
        "steps": steps,
        "goals": [render(c) for c in policy.get("invariants", [])],
        "checks": [],
    }
    # Shortest first: each length is its own checked question, so a counterexample found
    # at length k comes with checked proofs that nothing shorter exists.
    for k in range(1, steps + 1):
        enc = encode(policy, k)
        bounded = certify(enc.cnf)
        report["checks"].append(bounded)
        report["bounded"] = bounded
        if bounded.outcome == "sat" and bounded.checked and bounded.model is not None:
            calls = decode(enc, bounded.model)
            report["counterexample"] = calls
            report["readable"] = surface_calls(source, calls)
            report["replay"] = replay_counterexample(policy, calls)
            report["verdict"] = "hole found" if report["replay"]["confirmed"] else "unconfirmed"
            return report
        if bounded.outcome != "unsat" or not bounded.checked:
            report["verdict"] = "unknown"
            return report
    step = prove_step(policy)
    report["induction"] = step
    if step.outcome == "unsat" and step.checked:
        report["verdict"] = "proved for any number of calls"
        return report
    # Not provable one call at a time as written: try the suggested helper goals, which must
    # be proved together with the goals (helpers.py), so they cannot weaken the proof.
    suggested = [h for h in suggest(policy) if h not in policy.get("invariants", [])]
    if suggested:
        stronger = {**policy, "invariants": [*policy.get("invariants", []), *suggested]}
        if holds(stronger, initial_state(stronger)):
            step = prove_step(stronger)
            if step.outcome == "unsat" and step.checked:
                report["induction"] = step
                report["helpers"] = suggested
                report["verdict"] = "proved for any number of calls"
                return report
    report["verdict"] = f"proved up to {steps} calls"
    return report


def step_cubes(enc: Encoded) -> list[tuple[int, ...]]:
    """One piece per tool for a one-call question: a complete decision tree over the tool
    choices (tool 1; not 1 but 2; ...; none of them, the idle step), so the pieces cover
    every case (core/cubes.covers)."""
    sels = list(enc.steps[0]["sel"].values())
    return [tuple(-x for x in sels[:i]) + (sels[i],) for i in range(len(sels))] + [tuple(-x for x in sels)]


def goal_cubes(enc: Encoded, cube: tuple[int, ...]) -> list[tuple[int, ...]]:
    """A tool's piece split once more, by which goal breaks first after the call (goal 1
    breaks; 1 holds and 2 breaks; ...; all hold, which the formula rules out). Extending
    one leaf of a decision tree by another complete tree keeps the pieces covering."""
    used = {abs(x) for x in cube} | {1}  # variable 1 is the constant true
    goals: list[int] = []
    for g in enc.goals:
        if abs(g) not in used:
            used.add(abs(g))
            goals.append(g)
    if not goals:
        return [cube]
    return [cube + tuple(goals[:i]) + (-goals[i],) for i in range(len(goals))] + [cube + tuple(goals)]


def _solve_piece(cnf: CNF, cube: tuple[int, ...], seconds: float) -> tuple[tuple[int, ...], Answer | None]:
    result = run_cadical_lrat(with_cube(cnf, cube), seconds, DEFAULT_LRAT_LIMITS.max_proof_bytes)
    if result.status is Status.UNSAT and result.proof is not None:
        return cube, Answer(AnswerKind.LRAT, result.proof)
    if result.status is Status.SAT and result.model is not None:
        return cube, model_answer(result.model)
    return cube, None


def _solve_pieces(
    cnf: CNF, cubes: Sequence[tuple[int, ...]], seconds: float
) -> list[tuple[tuple[int, ...], Answer | None]]:
    """Each piece in its own solver process, as many at once as there are CPUs."""
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
        return list(pool.map(lambda c: _solve_piece(cnf, c, seconds), cubes))


def _parallel_check(
    cnf: CNF, results: Sequence[tuple[tuple[int, ...], Answer | None]]
) -> Callable[[CNF, Answer], bool]:
    """The join's check, with every piece's proof checked by cake_lpr up front, as many at
    once as there are CPUs. The join asks about each proof exactly as before (the same
    piece, the same proof); only the order of the work changes. Models are checked on the
    spot against the whole formula, as the join asks."""
    proofs = [(cube, a) for cube, a in results if a is not None and a.kind is AnswerKind.LRAT]
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
        oks = list(pool.map(lambda p: verify_answer(with_cube(cnf, p[0]), p[1]).ok, proofs))
    verdicts = {id(a): (with_cube(cnf, cube), ok) for (cube, a), ok in zip(proofs, oks, strict=True)}

    def check(formula: CNF, answer: Answer) -> bool:
        known = verdicts.get(id(answer))
        if known is not None and known[0] == formula:
            return known[1]
        return verify_answer(formula, answer).ok

    return check


def prove_step(policy: Policy, seconds: float = 300) -> Certified:
    """The induction step: whole if its proof fits; else one piece per tool, and a tool's
    piece that is still too big split by goal; then Levin's checked join (every piece's proof
    checked by cake_lpr and the pieces covering every case)."""
    enc = encode(policy, 1, start="invariant")
    whole = certify(enc.cnf, seconds)
    if whole.outcome != "unknown" or not whole.tools_started:
        return whole
    started = time.perf_counter()
    try:
        results = _solve_pieces(enc.cnf, step_cubes(enc), seconds)
        hard = [cube for cube, answer in results if answer is None]
        if hard:
            refined = _solve_pieces(enc.cnf, [c for cube in hard for c in goal_cubes(enc, cube)], seconds)
            by_tool: dict[tuple[int, ...], list[tuple[tuple[int, ...], Answer | None]]] = {}
            for cube, answer in refined:
                by_tool.setdefault(next(h for h in hard if cube[: len(h)] == h), []).append((cube, answer))
            results = [p for cube, answer in results for p in (by_tool.get(cube) or [(cube, answer)])]
        proofs = [a for _, a in results if a is not None and a.kind is AnswerKind.LRAT]
        biggest = max((len(a.payload) for a in proofs), default=0)
        solved = time.perf_counter()
        outcome, _ = join(enc.cnf, results, _parallel_check(enc.cnf, results))
    except SandboxUnavailable as e:
        return Certified(
            "unknown",
            False,
            not_started("solver or proof checker", e),
            enc.cnf.num_vars,
            len(enc.cnf.clauses),
            whole.solve_seconds + time.perf_counter() - started,
            0.0,
            tools_started=False,
        )
    done = time.perf_counter()
    reason = (
        f"{len(results)} pieces: every piece's proof verified and the pieces cover every case"
        if outcome == "unsat"
        else outcome
    )
    return Certified(
        outcome,
        outcome == "unsat",
        reason,
        enc.cnf.num_vars,
        len(enc.cnf.clauses),
        whole.solve_seconds + solved - started,
        done - solved,
        proof_bytes=biggest,
    )


def certify_split(cnf: CNF, depth: int, seconds: float = 300) -> dict[str, Any]:
    """Levin's way: split into pieces, solve each with a proof, and accept "no" only if
    every piece's proof checks and the pieces cover every case (certus.fastlane.join)."""
    started = time.perf_counter()
    cubes = split(cnf, depth)
    results: list[tuple[tuple[int, ...], Answer | None]] = []
    for cube in cubes:
        piece = with_cube(cnf, cube)
        result = run_cadical_lrat(piece, seconds, DEFAULT_LRAT_LIMITS.max_proof_bytes)
        if result.status is Status.UNSAT and result.proof is not None:
            results.append((cube, Answer(AnswerKind.LRAT, result.proof)))
        elif result.status is Status.SAT and result.model is not None:
            results.append((cube, model_answer(result.model)))
        else:
            results.append((cube, None))
    outcome, _ = join(cnf, results)
    return {"pieces": len(cubes), "outcome": outcome, "seconds": time.perf_counter() - started}
