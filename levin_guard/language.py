"""Richer policies, translated into the core format that the gate and the prover share.

Additions over the core format (policy.py):

- "enums": named lists of text values, e.g. {"domain": ["company.com", "partner.com"]}.
- Text arguments: an argument declared {"enum": "domain"} takes one of those values. Conditions
  ["is", ["arg", "to"], "company.com"] and ["in", ["arg", "to"], ["company.com", "partner.com"]].
  A value outside the list is denied.
- Context: "context": {"hour": 23, "weekday": 6} declares values the gate fills in at call time
  (UTC clock by default; Monday is 0), read with ["ctx", "hour"]. The prover treats them as any
  value in range at every call. Receipts record them, so replay is exact.
- Per-target counters: a field {"kind": "int", "max": 20, "per": "payee"} keeps one counter per
  value of the enum "payee". Read it as ["state", "sent", ["arg", "payee"]] and write it with the
  effect key "sent[payee]" (the counter for the payee named in the call). In goals,
  ["state", "sent", "each"] means every counter: the goal is checked for each value.

`normalize` turns such a policy into a core one: text values become their positions in the
list, context values become arguments every tool takes ("@hour"), and a tool that touches a
per-target counter becomes one core tool per target ("pay@payee=alice"). `core_call` maps a
call the same way; `surface_call` maps a core call back for people to read.
"""

import copy
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from levin_guard.policy import Policy, PolicyError

CONTEXT_RANGES = {"hour": 23, "weekday": 6, "minute": 59}


def is_extended(policy: Policy) -> bool:
    text = json.dumps(policy)
    return any(k in policy for k in ("enums", "context")) or '"per"' in text or '"enum"' in text


def _enums(policy: Policy) -> dict[str, list[str]]:
    enums = policy.get("enums", {})
    if not isinstance(enums, dict) or any(
        not isinstance(v, list) or not v or len(set(v)) != len(v) for v in enums.values()
    ):
        raise PolicyError("enums must map names to non-empty lists of distinct values")
    return enums


def _context(policy: Policy) -> dict[str, int]:
    ctx = policy.get("context", {})
    for name, top in ctx.items():
        if name not in CONTEXT_RANGES or top != CONTEXT_RANGES[name]:
            raise PolicyError(f"context {name!r}: use one of {CONTEXT_RANGES} with its range")
    return dict(ctx)


def _indexing_arg(tool: Mapping[str, Any], per: Mapping[str, str]) -> str | None:
    """The argument that picks a per-target counter in this tool, if it touches one."""
    found: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, list):
            if len(x) == 3 and x[0] == "state" and x[1] in per and isinstance(x[2], list):
                found.add(x[2][1])
            for part in x:
                walk(part)

    walk(tool.get("allow", ["true"]))
    for key, value in tool.get("effects", {}).items():
        walk(value)
        if "[" in key:
            found.add(key[key.index("[") + 1 : -1])
    if len(found) > 1:
        raise PolicyError("a tool may index per-target counters by one argument only")
    return next(iter(found), None)


def normalize(policy: Policy) -> dict[str, Any]:
    """The core policy (module docstring). Raises PolicyError on a malformed extension."""
    if not is_extended(policy):
        return copy.deepcopy(dict(policy))
    enums, context = _enums(policy), _context(policy)
    per = {name: spec["per"] for name, spec in policy["fields"].items() if "per" in spec}
    for name, enum in per.items():
        if enum not in enums:
            raise PolicyError(f"field {name} is per {enum!r}, which is not an enum")

    fields: dict[str, Any] = {}
    initial: dict[str, Any] = {}
    for name, spec in policy["fields"].items():
        if name in per:
            core = {k: v for k, v in spec.items() if k != "per"}
            start = policy.get("initial", {}).get(name, 0)
            for value in enums[per[name]]:
                fields[f"{name}@{value}"] = dict(core)
                initial[f"{name}@{value}"] = start[value] if isinstance(start, dict) else start
        else:
            fields[name] = spec
            initial[name] = policy.get("initial", {}).get(name)

    def rewrite(x: Any, arg_enums: Mapping[str, str], fixed: Mapping[str, str]) -> Any:
        if not isinstance(x, list) or not x:
            return x
        op = x[0]
        if op == "ctx":
            if x[1] not in context:
                raise PolicyError(f"context {x[1]!r} is not declared")
            return ["arg", f"@{x[1]}"]
        if op == "arg" and x[1] in fixed:
            return ["const", enums[arg_enums[x[1]]].index(fixed[x[1]])]
        if op == "state" and len(x) == 3:
            target = fixed.get(x[2][1]) if isinstance(x[2], list) else None
            if target is None:
                raise PolicyError(f"per-target counter {x[1]} read without its target argument")
            return ["state", f"{x[1]}@{target}"]
        if op in ("is", "in"):
            name = x[1][1]
            enum = arg_enums.get(name)
            if enum is None:
                raise PolicyError(f"{op}: argument {name!r} is not a text argument")
            wanted = [x[2]] if op == "is" else list(x[2])
            if any(w not in enums[enum] for w in wanted):
                raise PolicyError(f"{op}: a value is not in enum {enum!r}")
            arg = rewrite(["arg", name], arg_enums, fixed)
            return ["or", *[["eq", arg, ["const", enums[enum].index(w)]] for w in wanted]]
        return [op, *[rewrite(part, arg_enums, fixed) for part in x[1:]]]

    tools: dict[str, Any] = {}
    for tool, spec in policy["tools"].items():
        args = spec.get("args", {})
        arg_enums = {n: a["enum"] for n, a in args.items() if isinstance(a, dict)}
        for enum in arg_enums.values():
            if enum not in enums:
                raise PolicyError(f"tool {tool}: unknown enum {enum!r}")
        index = _indexing_arg(spec, per)
        if index is not None and index not in arg_enums:
            raise PolicyError(f"tool {tool}: {index!r} must be a text argument to pick a counter")
        targets: list[str | None] = list(enums[arg_enums[index]]) if index is not None else [None]
        for target in targets:
            fixed = {index: target} if index is not None and target is not None else {}
            core_args = {
                n: (len(enums[a["enum"]]) - 1 if isinstance(a, dict) else a) for n, a in args.items()
            }
            core_args.pop(index, None)
            core_args.update({f"@{k}": v for k, v in context.items()})
            effects = {}
            for key, value in spec.get("effects", {}).items():
                name = key.split("[")[0]
                core_key = f"{name}@{target}" if "[" in key else key
                effects[core_key] = rewrite(value, arg_enums, fixed)
            name = tool if index is None else f"{tool}@{index}={target}"
            tools[name] = {
                **{k: v for k, v in spec.items() if k not in ("args", "allow", "effects")},
                "args": core_args,
                "allow": rewrite(spec.get("allow", ["true"]), arg_enums, fixed),
                "effects": effects,
            }

    invariants: list[Any] = []
    for cond in policy.get("invariants", []):
        uses = {x for x in per if f'["state", "{x}", "each"]' in json.dumps(cond)}
        if not uses:
            invariants.append(rewrite(cond, {}, {}))
            continue
        if len({per[x] for x in uses}) != 1:
            raise PolicyError("a goal may use 'each' over one enum only")
        for value in enums[per[next(iter(uses))]]:
            text = json.dumps(cond)
            for x in uses:
                text = text.replace(f'["state", "{x}", "each"]', f'["state", "{x}@{value}"]')
            invariants.append(rewrite(json.loads(text), {}, {}))

    return {
        "name": policy.get("name", "policy"),
        "fields": fields,
        "initial": initial,
        "tools": tools,
        "invariants": invariants,
    }


def clock_context(policy: Policy, now: datetime | None = None) -> dict[str, int]:
    moment = now or datetime.now(UTC)
    values = {"hour": moment.hour, "weekday": moment.weekday(), "minute": moment.minute}
    return {k: values[k] for k in policy.get("context", {})}


def core_call(
    policy: Policy, tool: str, args: Mapping[str, Any], context: Mapping[str, int] | None = None
) -> tuple[str, dict[str, Any]]:
    """The core tool and arguments for a call (a malformed call maps to one the gate denies)."""
    spec = policy["tools"].get(tool)
    if spec is None:
        return tool, dict(args)  # the gate denies unknown tools
    enums = policy.get("enums", {})
    declared = spec.get("args", {})
    out: dict[str, Any] = {}
    for name, value in args.items():
        kind = declared.get(name)
        if isinstance(kind, dict):
            values = enums[kind["enum"]]
            # A value outside the list becomes -1, which the gate denies as out of range
            # (and replay denies the same way).
            out[name] = values.index(value) if value in values else -1
        else:
            out[name] = value
    index = _indexing_arg(spec, {n: s["per"] for n, s in policy["fields"].items() if "per" in s})
    name = tool
    if index is not None:
        if index not in args:
            return tool, out  # not a core tool: denied by default
        name = f"{tool}@{index}={args[index]}"
        out.pop(index)
    for key, value in (context if context is not None else clock_context(policy)).items():
        out[f"@{key}"] = value
    return name, out


def surface_call(policy: Policy, tool: str, args: Mapping[str, int]) -> tuple[str, dict[str, Any]]:
    """A core call as people wrote the policy: tool names, text values and context."""
    base, _, picked = tool.partition("@")
    spec = policy["tools"].get(base, {})
    enums = policy.get("enums", {})
    out: dict[str, Any] = {}
    if picked:
        index, _, target = picked.partition("=")
        out[index] = target
    for name, number in args.items():
        kind = spec.get("args", {}).get(name)
        out[name] = enums[kind["enum"]][number] if isinstance(kind, dict) else number
    return base, out


def surface_calls(
    policy: Policy, calls: Sequence[tuple[str, Mapping[str, int]]]
) -> list[tuple[str, dict[str, Any]]]:
    return [surface_call(policy, tool, args) for tool, args in calls]
