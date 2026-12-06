"""Trajectory policies for agent tool calls, and the gate that enforces them.

A policy is plain data (JSON), written by the company that runs the agents. It names:
- the state a session carries: bounded whole numbers ("int", 0..max) and yes/no "flag"s;
- the tools an agent may call, each with labels (money, identity, production-data, ...),
  whole-number arguments (0..max), the rule that must hold for a call to be allowed, and
  what the call changes;
- the invariants: what must be true after every call (the business goals).

The gate is a pure function: same policy, state and call, same decision. A tool the policy
does not name is denied by default. Every decision becomes a receipt in a hash chain that
anyone holding the policy can replay to recheck every decision (`replay`).

Expressions: ["const", n] | ["state", field] | ["arg", name] | ["add", e1, e2]
Conditions:  ["true"] | ["false"] | ["flag", field] | ["not", c] | ["and", c, ...] |
             ["or", c, ...] | ["le", e1, e2] | ["eq", e1, e2]
Effects:     {field: expression or condition}, all computed from the state before the call.
"""

import copy
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

Policy = Mapping[str, Any]
State = dict[str, int | bool]


class PolicyError(ValueError):
    """The policy is malformed: the gate refuses to load it."""


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(policy: Policy) -> str:
    return hashlib.sha256(canonical(policy)).hexdigest()


# Evaluation -------------------------------------------------------------------------
def eval_expr(expr: Sequence[Any], state: Mapping[str, Any], args: Mapping[str, int]) -> int:
    op = expr[0]
    if op == "const":
        return int(expr[1])
    if op == "state":
        return int(state[expr[1]])
    if op == "arg":
        return int(args[expr[1]])
    if op == "add":
        return eval_expr(expr[1], state, args) + eval_expr(expr[2], state, args)
    raise PolicyError(f"unknown expression {op!r}")


def eval_cond(cond: Sequence[Any], state: Mapping[str, Any], args: Mapping[str, int]) -> bool:
    op = cond[0]
    if op == "true":
        return True
    if op == "false":
        return False
    if op == "flag":
        return bool(state[cond[1]])
    if op == "not":
        return not eval_cond(cond[1], state, args)
    if op == "and":
        return all(eval_cond(c, state, args) for c in cond[1:])
    if op == "or":
        return any(eval_cond(c, state, args) for c in cond[1:])
    if op == "le":
        return eval_expr(cond[1], state, args) <= eval_expr(cond[2], state, args)
    if op == "eq":
        return eval_expr(cond[1], state, args) == eval_expr(cond[2], state, args)
    raise PolicyError(f"unknown condition {op!r}")


# Validation -------------------------------------------------------------------------
def _check_expr(policy: Policy, expr: Any, args: Mapping[str, int]) -> None:
    if not isinstance(expr, list | tuple) or not expr:
        raise PolicyError(f"not an expression: {expr!r}")
    op = expr[0]
    if op == "const" and len(expr) == 2 and isinstance(expr[1], int) and expr[1] >= 0:
        return
    if op == "state" and len(expr) == 2 and policy["fields"].get(expr[1], {}).get("kind") == "int":
        return
    if op == "arg" and len(expr) == 2 and expr[1] in args:
        return
    if op == "add" and len(expr) == 3:
        _check_expr(policy, expr[1], args)
        _check_expr(policy, expr[2], args)
        return
    raise PolicyError(f"bad expression: {expr!r}")


def _check_cond(policy: Policy, cond: Any, args: Mapping[str, int]) -> None:
    if not isinstance(cond, list | tuple) or not cond:
        raise PolicyError(f"not a condition: {cond!r}")
    op = cond[0]
    if op in ("true", "false") and len(cond) == 1:
        return
    if op == "flag" and len(cond) == 2 and policy["fields"].get(cond[1], {}).get("kind") == "flag":
        return
    if op == "not" and len(cond) == 2:
        _check_cond(policy, cond[1], args)
        return
    if op in ("and", "or") and len(cond) >= 2:
        for c in cond[1:]:
            _check_cond(policy, c, args)
        return
    if op in ("le", "eq") and len(cond) == 3:
        _check_expr(policy, cond[1], args)
        _check_expr(policy, cond[2], args)
        return
    raise PolicyError(f"bad condition: {cond!r}")


def validate(policy: Policy) -> None:
    """Raise PolicyError unless every name, type and bound in the policy is well formed."""
    fields = policy.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise PolicyError("the policy needs fields")
    for name, spec in fields.items():
        if spec.get("kind") == "int":
            if not isinstance(spec.get("max"), int) or spec["max"] < 1:
                raise PolicyError(f"field {name} needs a positive whole-number max")
        elif spec.get("kind") != "flag":
            raise PolicyError(f"field {name} must be an int or a flag")
    initial = policy.get("initial", {})
    for name, spec in fields.items():
        value = initial.get(name)
        if spec["kind"] == "flag" and not isinstance(value, bool):
            raise PolicyError(f"initial value of {name} must be true or false")
        if spec["kind"] == "int" and (
            isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= spec["max"]
        ):
            raise PolicyError(f"initial value of {name} must be within 0..{spec['max']}")
    for tool, spec in policy.get("tools", {}).items():
        args = spec.get("args", {})
        if any(not isinstance(m, int) or m < 0 for m in args.values()):
            raise PolicyError(f"tool {tool}: argument bounds must be whole numbers")
        _check_cond(policy, spec.get("allow", ["true"]), args)
        for target, value in spec.get("effects", {}).items():
            if target not in fields:
                raise PolicyError(f"tool {tool} changes unknown field {target}")
            if fields[target]["kind"] == "int":
                _check_expr(policy, value, args)
            else:
                _check_cond(policy, value, args)
    for cond in policy.get("invariants", []):
        _check_cond(policy, cond, {})


# The gate ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str
    after: State


def initial_state(policy: Policy) -> State:
    return dict(policy["initial"])


def decide(
    policy: Policy,
    state: Mapping[str, Any],
    tool: str,
    args: Mapping[str, int],
    check_invariants: bool = True,
) -> Decision:
    """Allow or deny one tool call, before it runs. With `check_invariants`, a call whose
    result would break an invariant is denied too (the runtime check); without it, only
    the company's rules decide (what the prover analyses)."""
    before = dict(state)
    spec = policy["tools"].get(tool)
    if spec is None:
        return Decision(False, f"{tool} is not in the policy (denied by default)", before)
    declared = spec.get("args", {})
    if set(args) != set(declared):
        return Decision(False, f"{tool} takes arguments {sorted(declared)}", before)
    for name, value in args.items():
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= declared[name]:
            return Decision(False, f"argument {name} must be within 0..{declared[name]}", before)
    if not eval_cond(spec.get("allow", ["true"]), before, args):
        return Decision(False, f"{tool}: the policy's rule does not allow this call", before)
    after = dict(before)
    for target, value in spec.get("effects", {}).items():
        field = policy["fields"][target]
        if field["kind"] == "int":
            result = eval_expr(value, before, args)
            if not 0 <= result <= field["max"]:
                return Decision(False, f"{target} would leave 0..{field['max']}", before)
            after[target] = result
        else:
            after[target] = eval_cond(value, before, args)
    if check_invariants:
        for index, cond in enumerate(policy.get("invariants", [])):
            if not eval_cond(cond, after, {}):
                return Decision(False, f"would break invariant {index + 1}", before)
    return Decision(True, "allowed", after)


def holds(policy: Policy, state: Mapping[str, Any]) -> bool:
    return all(eval_cond(c, state, {}) for c in policy.get("invariants", []))


# Receipts ---------------------------------------------------------------------------
GENESIS = "0" * 64


def receipt(
    policy: Policy,
    prev: str,
    seq: int,
    tool: str,
    args: Mapping[str, int],
    before: State,
    decision: Decision,
) -> dict[str, Any]:
    body = {
        "seq": seq,
        "prev": prev,
        "policy": digest(policy),
        "tool": tool,
        "args": dict(args),
        "before": before,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "after": decision.after,
    }
    return {**body, "hash": hashlib.sha256(canonical(body)).hexdigest()}


SIGNATURE_FIELDS = ("signer", "signature")


class Session:
    """One agent session behind the gate: its state and its receipt chain. With `sink`, every
    receipt is also appended to that file as one JSON line, as soon as it is made. With
    `signer` (levin_guard.signing.Signer), every receipt is signed with the company's key."""

    def __init__(
        self, policy: Policy, sink: Path | None = None, signer: Any = None, clock: Any = None
    ) -> None:
        from levin_guard.language import is_extended, normalize

        self.source = copy.deepcopy(dict(policy))
        self.extended = is_extended(policy)
        self.policy = normalize(policy)
        validate(self.policy)
        self.clock = clock  # () -> {"hour": ..., ...} for context; default: the UTC clock
        self.state = initial_state(self.policy)
        self.receipts: list[dict[str, Any]] = []
        self.sink = sink
        self.signer = signer

    def call(
        self, tool: str, args: Mapping[str, Any] | None = None, context: Mapping[str, int] | None = None
    ) -> Decision:
        args = dict(args or {})
        if self.extended:
            from levin_guard.language import core_call

            if context is None and self.clock is not None:
                context = self.clock()
            tool, args = core_call(self.source, tool, args, context)
        decision = decide(self.policy, self.state, tool, args)
        prev = self.receipts[-1]["hash"] if self.receipts else GENESIS
        made = receipt(self.policy, prev, len(self.receipts), tool, args, self.state, decision)
        if self.signer is not None:
            made["signer"] = self.signer.public_hex
            made["signature"] = self.signer.sign(bytes.fromhex(made["hash"]))
        self.receipts.append(made)
        if self.sink is not None:
            with self.sink.open("a") as out:
                out.write(json.dumps(made, sort_keys=True) + "\n")
        self.state = dict(decision.after)
        return decision


def read_receipts(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def replay(
    policy: Policy, receipts: Sequence[Mapping[str, Any]], public_key: str | None = None
) -> tuple[bool, str]:
    """Recheck a receipt chain from the policy alone: every hash, every link, every
    decision and every state. With `public_key` (hex), every receipt must also carry a valid
    signature by that key. Returns (ok, the first problem found)."""
    from levin_guard.language import is_extended, normalize

    if is_extended(policy):
        policy = normalize(policy)
    state = initial_state(policy)
    prev = GENESIS
    for index, rec in enumerate(receipts):
        body = {k: v for k, v in rec.items() if k != "hash" and k not in SIGNATURE_FIELDS}
        if hashlib.sha256(canonical(body)).hexdigest() != rec.get("hash"):
            return False, f"receipt {index}: its hash does not match its contents"
        if public_key is not None:
            from levin_guard.signing import verify

            if rec.get("signer") != public_key or not verify(
                public_key, str(rec.get("signature", "")), bytes.fromhex(rec["hash"])
            ):
                return False, f"receipt {index}: not signed by the expected key"
        if rec["seq"] != index or rec["prev"] != prev:
            return False, f"receipt {index}: the chain is broken"
        if rec["policy"] != digest(policy):
            return False, f"receipt {index}: made under a different policy"
        if rec["before"] != state:
            return False, f"receipt {index}: the state before the call does not match"
        decision = decide(policy, state, rec["tool"], rec["args"])
        if (decision.allowed, decision.reason, decision.after) != (
            rec["allowed"],
            rec["reason"],
            rec["after"],
        ):
            return False, f"receipt {index}: the decision does not replay"
        state = dict(decision.after)
        prev = rec["hash"]
    return True, "every decision replays" + (", every signature checks" if public_key else "")
