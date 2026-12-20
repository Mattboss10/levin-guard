"""Richer policies, translated into the core format that the gate and the prover share.

Additions over the core format (policy.py):

- "enums": named lists of text values, e.g. {"domain": ["company.com", "partner.com"]}.
- Text arguments: an argument declared {"enum": "domain"} takes one of those values. Conditions
  ["is", ["arg", "to"], "company.com"] and ["in", ["arg", "to"], ["company.com", "partner.com"]].
  A value outside the list is denied.
- Context: "context": {"hour": 23, "weekday": 6} declares values the gate fills in at call time
  (UTC clock by default; Monday is 0), read with ["ctx", "hour"]. The prover treats them as any
  value in range at every call. Receipts record them, so replay is exact.
- Free text: an argument declared {"text": "any"} (file contents, a message body) is passed to
  the tool untouched and never reasoned about; it may be left out of a call. Receipts do not
  record it.
- Path classes: an argument declared {"path": {"drafts": ["/work/drafts"], "secrets":
  ["/work/secrets"]}, "root": "/work"} takes the name of the first class whose folder holds the
  path (in declaration order), read with "is" and "in" like a text value. A relative path is
  read against "root". The path is made absolute and normalized first, and links are
  followed (os.path.realpath) unless "resolve": false; a path in no class, or not text, is
  denied.
- Per-target counters: a field {"kind": "int", "max": 20, "per": "payee"} keeps one counter per
  value of the enum "payee". Read it as ["state", "sent", ["arg", "payee"]] and write it with the
  effect key "sent[payee]" (the counter for the payee named in the call). In goals,
  ["state", "sent", "each"] means every counter: the goal is checked for each value.
- Decimal numbers: an argument declared {"decimal": 2, "max": 250000} takes a number with at
  most 2 places after the point and counts it in hundredths (money: 98.7 is 9870 cents).
  Limits in "allow", "effects" and goals are written in that smallest unit. A number with more
  places, one that is not a number, or one outside 0..max once scaled, is denied.
- Lists of text values: an argument declared {"enum": "people", "many": true} takes a list whose
  every value is in the enum (email recipients, meeting participants); anything else is denied.
  The gate and the receipts hold it as a set, one bit per value of the enum; null is no values.
- Defaults: a text-value or decimal argument may declare "default", the value the gate uses
  when a call leaves the argument out (as the tool itself would). An enum may hold null, so a
  recipient that may be left out to keep the current one is {"enum": "payee_or_keep",
  "default": null} with null in the list; leaving it out and sending null read the same.

`normalize` turns such a policy into a core one: text values become their positions in the
list, context values become arguments every tool takes ("@hour"), and a tool that touches a
per-target counter becomes one core tool per target ("pay@payee=alice"). `core_call` maps a
call the same way; `surface_call` maps a core call back for people to read.
"""

import copy
import decimal
import json
import os
import posixpath
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from levin_guard.policy import Policy, PolicyError

CONTEXT_RANGES = {"hour": 23, "weekday": 6, "minute": 59}


def _arg_kinds(policy: Policy) -> list[Any]:
    return [a for spec in policy.get("tools", {}).values() for a in spec.get("args", {}).values()]


def is_extended(policy: Policy) -> bool:
    text = json.dumps(policy)
    if any(
        isinstance(a, dict) and ("path" in a or "text" in a or "decimal" in a) for a in _arg_kinds(policy)
    ):
        return True
    return any(k in policy for k in ("enums", "context")) or '"per"' in text or '"enum"' in text


def _path_enum(tool: str, arg: str) -> str:
    return f"@path:{tool}.{arg}"


def scaled(value: Any, places: int) -> int:
    """A decimal argument's value counted in its smallest unit (value x 10**places), or -1,
    which the gate denies, when it is not a number or has more places than declared."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return -1
    exact = decimal.Decimal(str(value)).scaleb(places)
    if not exact.is_finite() or exact != exact.to_integral_value():
        return -1
    return int(exact)


def _check_decimal(where: str, kind: Mapping[str, Any]) -> None:
    places, top = kind.get("decimal"), kind.get("max")
    if isinstance(places, bool) or not isinstance(places, int) or not 0 <= places <= 6:
        raise PolicyError(f"{where}: decimal must be the number of places, 0 to 6")
    if isinstance(top, bool) or not isinstance(top, int) or top < 1:
        raise PolicyError(f"{where}: a decimal argument needs a whole-number max of at least 1")
    if "default" in kind and not 0 <= scaled(kind["default"], places) <= top:
        raise PolicyError(f"{where}: the default must be a number the argument accepts")


def _desugar(policy: Policy) -> dict[str, Any]:
    """Path classes become text values (one list per argument), decimal arguments become whole
    numbers, and free-text arguments leave the core call."""
    out = copy.deepcopy(dict(policy))
    enums = dict(out.get("enums", {}))
    for tool, spec in out.get("tools", {}).items():
        args = {}
        for name, kind in spec.get("args", {}).items():
            where = f"tool {tool}: argument {name}"
            if isinstance(kind, dict) and "text" in kind:
                if kind["text"] != "any":
                    raise PolicyError(f"{where}: text must be 'any'")
                if "default" in kind:
                    raise PolicyError(f"{where}: free text may be left out already; it takes no default")
                continue
            if isinstance(kind, dict) and "decimal" in kind:
                _check_decimal(where, kind)
                args[name] = kind["max"]
                continue
            if isinstance(kind, dict) and "many" in kind:
                listed = enums.get(kind.get("enum"))
                if kind["many"] is not True or not isinstance(listed, list):
                    raise PolicyError(f"{where}: a list argument is {{'enum': NAME, 'many': true}}")
                default = kind.get("default", [])
                if not isinstance(default, list) or any(v not in listed for v in default):
                    raise PolicyError(f"{where}: the default must be a list of values of {kind['enum']!r}")
                args[name] = 2 ** len(listed) - 1  # a set of values, one bit per value
                continue
            if isinstance(kind, dict) and "enum" in kind and "default" in kind:
                listed = enums.get(kind["enum"])
                if not isinstance(listed, list) or kind["default"] not in listed:
                    raise PolicyError(f"{where}: the default must be one of the values of {kind['enum']!r}")
            if isinstance(kind, dict) and "path" in kind:
                classes = kind["path"]
                if (
                    not isinstance(classes, dict)
                    or not classes
                    or any(
                        not isinstance(v, list)
                        or not all(isinstance(d, str) and d.startswith("/") for d in v)
                        for v in classes.values()
                    )
                ):
                    raise PolicyError(
                        f"tool {tool}: argument {name}: path classes map names to absolute folders"
                    )
                enums[_path_enum(tool, name)] = list(classes)
                args[name] = {"enum": _path_enum(tool, name)}
                continue
            args[name] = kind
        spec["args"] = args
    if enums:
        out["enums"] = enums
    return out


def classify_path(kind: Mapping[str, Any], value: Any) -> str | None:
    """The class a path argument falls in (module docstring), or None."""
    if not isinstance(value, str) or not value or "\0" in value:
        return None
    root = kind.get("root", "/")
    path = posixpath.normpath(posixpath.join(root, value))
    if kind.get("resolve", True):
        path = os.path.realpath(path)
    for name, folders in kind["path"].items():
        for folder in folders:
            folder = posixpath.normpath(folder)
            if kind.get("resolve", True):
                folder = os.path.realpath(folder)
            if path == folder or path.startswith(folder.rstrip("/") + "/"):
                return str(name)
    return None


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
    policy = _desugar(policy)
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


def render(x: Any) -> str:
    """A condition or expression as people read it: ["le", ["state", "writes"], ["const", 20]]
    becomes "writes <= 20"."""
    if not isinstance(x, list) or not x:
        return json.dumps(x)
    op, rest = x[0], x[1:]
    infix = {"le": "<=", "eq": "==", "add": "+"}
    if op in infix:
        return f"{render(rest[0])} {infix[op]} {render(rest[1])}"
    if op in ("state", "flag", "arg", "ctx"):
        return str(rest[0]) + (f"[{render(rest[1])}]" if len(rest) > 1 else "")
    if op == "const":
        return str(rest[0])
    if op in ("true", "false"):
        return op
    if op == "not":
        return f"not {render(rest[0])}"
    if op in ("and", "or"):
        return "(" + f" {op} ".join(render(r) for r in rest) + ")"
    if op == "is":
        return f"{render(rest[0])} is {rest[1]}"
    if op == "in":
        return f"{render(rest[0])} in {', '.join(map(str, rest[1]))}"
    return json.dumps(x)


def explain(policy: Policy, tool: str, args: Mapping[str, Any], reason: str = "") -> str | None:
    """For the agent, not the receipt: why a call was refused, in the policy's own words. A path
    in no known folder names the folders; a text value outside its list names the list; a
    broken goal is written out. The receipt keeps the gate's exact reason."""
    spec = policy.get("tools", {}).get(tool, {})
    for name, kind in spec.get("args", {}).items():
        if not isinstance(kind, dict) or name not in args:
            continue
        if "path" in kind and classify_path(kind, args[name]) is None:
            folders = "; ".join(f"{c}: {', '.join(d)}" for c, d in kind["path"].items())
            root = f" Relative paths are read from {kind['root']}." if "root" in kind else ""
            given = str(args[name])[:200]
            return f"{name} {given!r} is in none of the policy's folders ({folders}).{root}"
        if "enum" in kind and kind.get("many"):
            values = policy.get("enums", {}).get(kind["enum"], [])
            given = [] if args[name] is None else args[name]  # null is no values, as in core_call
            if not isinstance(given, list | tuple):
                return f"{name} must be a list of values of {kind['enum']!r}"
            outside = [v for v in given if v not in values]
            if outside:
                return f"{name} may only hold values of {kind['enum']!r}; not: {', '.join(map(str, outside))}"
        elif "enum" in kind:
            values = policy.get("enums", {}).get(kind["enum"], [])
            if args[name] not in values:
                return f"{name} must be one of: {', '.join(map(str, values))}"
        if "decimal" in kind and not 0 <= scaled(args[name], kind["decimal"]) <= kind["max"]:
            top = decimal.Decimal(kind["max"]).scaleb(-kind["decimal"])
            return f"{name} must be a number from 0 to {top} with at most {kind['decimal']} decimal places"
    if reason.startswith("would break invariant "):
        try:
            index = int(reason.rsplit(" ", 1)[1]) - 1
            goal = (
                normalize(policy)["invariants"][index] if is_extended(policy) else policy["invariants"][index]
            )
        except (ValueError, IndexError, KeyError, PolicyError):
            return None
        return f"the goal it would break: {render(goal)}"
    if reason.endswith(": the policy's rule does not allow this call") and "allow" in spec:
        if spec["allow"] == ["false"]:
            return f"{tool} is never allowed through the gate by this policy; it stays with a person"
        return f"the rule it fails: {render(spec['allow'])}"
    return None


def core_call(
    policy: Policy, tool: str, args: Mapping[str, Any], context: Mapping[str, int] | None = None
) -> tuple[str, dict[str, Any]]:
    """The core tool and arguments for a call (a malformed call maps to one the gate denies)."""
    spec = policy["tools"].get(tool)
    if spec is None:
        return tool, dict(args)  # the gate denies unknown tools
    raw = spec.get("args", {})
    policy = _desugar(policy)
    spec = policy["tools"][tool]
    enums = policy.get("enums", {})
    declared = spec.get("args", {})
    # A declared default stands in for an argument the call leaves out (module docstring).
    left_out = {
        n: k["default"] for n, k in raw.items() if isinstance(k, dict) and "default" in k and n not in args
    }
    args = {**args, **left_out}
    out: dict[str, Any] = {}
    for name, value in args.items():
        kind = declared.get(name)
        given = raw.get(name)
        if isinstance(given, dict) and "text" in given:
            continue  # free text: passed to the tool, never reasoned about
        if isinstance(given, dict) and "decimal" in given:
            out[name] = scaled(value, given["decimal"])  # -1 when it cannot be read: denied
        elif isinstance(given, dict) and given.get("many"):
            values = enums[given["enum"]]
            # A list becomes a set of values, one bit per value of the enum; a value outside the
            # list (or anything but a list) makes it -1, which the gate denies. null is no values.
            value = [] if value is None else value
            ok = isinstance(value, list | tuple) and all(v in values for v in value)
            out[name] = sum({1 << values.index(v) for v in value}) if ok else -1
        elif isinstance(given, dict) and "path" in given:
            picked = classify_path(given, value)
            out[name] = enums[kind["enum"]].index(picked) if picked is not None else -1
        elif isinstance(kind, dict):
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
    raw = policy.get("tools", {}).get(tool.partition("@")[0], {}).get("args", {})
    policy = _desugar(policy)
    base, _, picked = tool.partition("@")
    spec = policy["tools"].get(base, {})
    enums = policy.get("enums", {})
    out: dict[str, Any] = {}
    if picked:
        index, _, target = picked.partition("=")
        out[index] = target
    for name, number in args.items():
        kind = spec.get("args", {}).get(name)
        given = raw.get(name)
        if isinstance(given, dict) and "decimal" in given:
            out[name] = float(decimal.Decimal(number).scaleb(-given["decimal"]))
        elif isinstance(given, dict) and given.get("many"):
            out[name] = [v for i, v in enumerate(enums[given["enum"]]) if number >> i & 1]
        else:
            out[name] = enums[kind["enum"]][number] if isinstance(kind, dict) else number
    return base, out


def surface_calls(
    policy: Policy, calls: Sequence[tuple[str, Mapping[str, int]]]
) -> list[tuple[str, dict[str, Any]]]:
    return [surface_call(policy, tool, args) for tool, args in calls]
