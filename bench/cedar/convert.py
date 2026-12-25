"""A test converter, not a product: plain Cedar policies into levin-guard's policy format.

It covers what AWS's example policies for agent tools use (bench/cedar/run.py measures how much of
that). One converted policy is for one caller: Cedar's `principal` is fixed for a session, so its
type, id and tags are worked out here and only conditions on the call's arguments remain.

What Cedar does not contain has to be added by a person: what each call changes (fields and
effects) and what must never happen (invariants). `convert` takes them as `tracking`.

Text arguments become a list of representative values: every value the policies name, examples of
every `like` pattern, and OTHER for the rest. That is enough to ask the prover a question; a gate
running on real text would need a classifier in front.
"""

import fnmatch
import json
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

import cedarpy

OTHER = "<any other value>"
PLACES = 4  # Cedar's decimal has four places
MISSING = object()


class Unsupported(Exception):
    """The policy uses something this converter, or levin-guard's format, cannot say."""


def parse(source: str) -> list[dict[str, Any]]:
    return list(json.loads(cedarpy.policies_to_json_str(source))["staticPolicies"].values())


def _path(node: Any) -> list[str] | None:
    """context.input.a.b -> ["context", "input", "a", "b"]"""
    if "Var" in node:
        return [node["Var"]]
    if "." in node:
        left = _path(node["."]["left"])
        return None if left is None else [*left, node["."]["attr"]]
    return None


def _glob(pattern: Sequence[Any]) -> str:
    text = "".join("*" if p == "Wildcard" else p["Literal"] for p in pattern)
    if any(c in text for c in "?["):
        raise Unsupported("a `like` pattern with ? or [")
    return text


class _Caller:
    """The caller's side of a condition, computed now: Python values, or MISSING."""

    def __init__(self, caller: Mapping[str, Any]) -> None:
        self.caller = caller

    def value(self, node: Any) -> Any:
        if "Value" in node:
            return node["Value"]
        if "getTag" in node and _path(node["getTag"]["left"]) == ["principal"]:
            return self.caller["tags"].get(node["getTag"]["right"]["Value"], MISSING)
        path = _path(node)
        if path and path[0] == "principal":
            found: Any = self.caller["attrs"]
            for part in path[1:]:
                found = found.get(part, MISSING) if isinstance(found, Mapping) else MISSING
            return found
        raise Unsupported("a value that is not the caller's")


def _is_caller(node: Any) -> bool:
    return '"principal"' in json.dumps(node)


class _Tool:
    """Conditions on one tool's arguments. First pass (`values`) collects the values named."""

    def __init__(self, name: str, schema: Mapping[str, str], caller: Mapping[str, Any]) -> None:
        self.name, self.schema, self.caller = name, schema, _Caller(caller)
        self.texts: dict[str, set[Any]] = {}
        self.tops: dict[str, int] = {}

    def _arg(self, node: Any, *kinds: str) -> str:
        path = _path(node)
        if path and path[:2] == ["context", "system"]:
            raise Unsupported("dates and times of day to the minute (context.system.now)")
        if not path or path[:2] != ["context", "input"]:
            raise Unsupported(f"the expression {next(iter(node))}")
        if len(path) != 3:
            raise Unsupported("a value inside a nested object argument")
        kind = self.schema.get(path[2], "").rstrip("?")
        if kind not in kinds:
            raise Unsupported(f"argument {path[2]} used as {'/'.join(kinds)}, declared {kind or 'nowhere'}")
        return path[2]

    def _text(self, node: Any, *values: Any) -> str:
        arg = self._arg(node, "text")
        seen = self.texts.setdefault(arg, {OTHER})
        seen.update(values)
        if self.schema[arg].endswith("?"):
            seen.add(None)
        return arg

    def _number(self, node: Any, kind: str) -> list[Any]:
        if kind == "int" and "Value" in node:
            return ["const", node["Value"]]
        if kind == "decimal" and "decimal" in node:
            return ["const", int(Decimal(node["decimal"][0]["Value"]).scaleb(PLACES))]
        return ["arg", self._arg(node, kind)]

    def _compare(self, op: str, left: Any, right: Any, kind: str) -> list[Any]:
        a, b = self._number(left, kind), self._number(right, kind)
        for one, two in ((a, b), (b, a)):
            if one[0] == "arg" and two[0] == "const":
                if two[1] < 0:
                    raise Unsupported("a negative number")
                self.tops[one[1]] = max(self.tops.get(one[1], 1), 4 * two[1])
        return {
            "<=": ["le", a, b],
            "<": ["not", ["le", b, a]],
            ">=": ["le", b, a],
            ">": ["not", ["le", a, b]],
            "==": ["eq", a, b],
        }[op]

    def cond(self, node: Any) -> list[Any]:
        op, body = next(iter(node.items()))
        if op == "&&":
            left = self.cond(body["left"])
            return left if left == ["false"] else ["and", left, self.cond(body["right"])]
        if op == "||":
            left = self.cond(body["left"])
            return left if left == ["true"] else ["or", left, self.cond(body["right"])]
        if op == "!":
            return ["not", self.cond(body["arg"])]
        if op == "Value" and isinstance(body, bool):
            return [str(body).lower()]
        if _is_caller(node):
            return [str(self._caller_cond(op, body)).lower()]
        if op in ("<", "<=", ">", ">="):
            return self._compare(op, body["left"], body["right"], "int")
        methods = {"lessThan": "<", "lessThanOrEqual": "<=", "greaterThan": ">", "greaterThanOrEqual": ">="}
        if op in methods:
            return self._compare(methods[op], body[0], body[1], "decimal")
        if op in ("==", "!="):
            value = body["right"].get("Value", MISSING)
            if isinstance(value, str):
                made: list[Any] = ["is", ["arg", self._text(body["left"], value)], value]
            else:
                made = self._compare("==", body["left"], body["right"], "int")
            return made if op == "==" else ["not", made]
        if op == "contains" and "Set" in body["left"]:
            values = [v.get("Value", MISSING) for v in body["left"]["Set"]]
            if all(isinstance(v, str) for v in values):
                return ["in", ["arg", self._text(body["right"], *values)], values]
        if op == "like":
            glob = _glob(body["pattern"])
            arg = self._text(body["left"], glob.replace("*", ""), glob.replace("*", "-x-"))
            fits = [v for v in self.values(arg) if v is not None and fnmatch.fnmatchcase(v, glob)]
            return ["in", ["arg", arg], fits]
        if op == "has" and _path(body["left"]) == ["context", "input"]:
            if not self.schema.get(body["attr"], "").endswith("?"):
                return ["true"]
            arg = self._text({".": {"left": body["left"], "attr": body["attr"]}})
            return ["not", ["is", ["arg", arg], None]]
        if op == ".":
            return ["is", ["arg", self._arg(node, "bool")], True]
        raise Unsupported(f"the operator {op}")

    def _caller_cond(self, op: str, body: Any) -> bool:
        if op == "hasTag":
            return body["right"]["Value"] in self.caller.caller["tags"]
        if op == "has":
            holder = (
                self.caller.value(body["left"]) if "Var" not in body["left"] else self.caller.caller["attrs"]
            )
            return holder is not MISSING and body["attr"] in holder
        if op in ("==", "!="):
            return (self.caller.value(body["left"]) == self.caller.value(body["right"])) == (op == "==")
        if op == "like":
            value = self.caller.value(body["left"])
            return value is not MISSING and fnmatch.fnmatchcase(value, _glob(body["pattern"]))
        raise Unsupported(f"the operator {op} on the caller")

    def values(self, arg: str) -> list[Any]:
        return sorted(self.texts.get(arg, ()), key=lambda v: (v is None, v or ""))

    def args(self) -> tuple[dict[str, Any], dict[str, list[Any]]]:
        """Arguments no rule reads pass through as free text."""
        made: dict[str, Any] = {}
        enums: dict[str, list[Any]] = {}
        for arg, declared in self.schema.items():
            kind = declared.rstrip("?")
            enum = f"{self.name}.{arg}"
            if arg in self.texts:
                enums[enum] = self.values(arg)
                made[arg] = {"enum": enum} | ({"default": None} if declared.endswith("?") else {})
            elif kind == "bool":
                enums[enum] = [False, True]
                made[arg] = {"enum": enum}
            elif arg in self.tops and kind == "int":
                made[arg] = self.tops[arg]
            elif arg in self.tops:
                made[arg] = {"decimal": PLACES, "max": self.tops[arg]}
            else:
                made[arg] = {"text": "any"}
        return made, enums


def _scope(policy: Mapping[str, Any], caller: Mapping[str, Any], tool: str) -> bool:
    who, what = policy["principal"], policy["action"]
    if who["op"] == "is" and who["entity_type"] != caller["type"]:
        return False
    if who["op"] == "==" and (who["entity"]["type"], who["entity"]["id"]) != (caller["type"], caller["id"]):
        return False
    if who["op"] not in ("All", "is", "=="):
        raise Unsupported("groups of callers (principal in ...)")
    if what["op"] == "All":
        return True
    named = what.get("entities") or [what["entity"]]
    return any(e["id"] == tool for e in named)


def convert(
    name: str,
    policies: Sequence[Mapping[str, Any]],
    tools: Mapping[str, Mapping[str, str]],
    caller: Mapping[str, Any],
    tracking: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Every tool with Cedar's rule: some permit holds and no forbid does."""
    tracking = tracking or {
        "fields": {"unused": {"kind": "flag"}},
        "initial": {"unused": False},
        "effects": {},
        "invariants": [],
    }
    out: dict[str, Any] = {"name": name, "enums": {}, "tools": {}}
    out |= {k: tracking[k] for k in ("fields", "initial", "invariants")}
    for tool, schema in tools.items():
        made = _Tool(tool, schema, caller)
        for _ in range(2):  # the second pass sees every value the first one collected
            rules: dict[str, list[Any]] = {"permit": [], "forbid": []}
            for policy in policies:
                if not _scope(policy, caller, tool):
                    continue
                parts = [
                    made.cond(c["body"]) if c["kind"] == "when" else ["not", made.cond(c["body"])]
                    for c in policy.get("conditions", [])
                ]
                rules[policy["effect"]].append(["and", *parts] if parts else ["true"])
        allow = ["or", *rules["permit"]] if rules["permit"] else ["false"]
        if rules["forbid"]:
            allow = ["and", allow, ["not", ["or", *rules["forbid"]]]]
        args, enums = made.args()
        out["enums"] |= enums
        out["tools"][tool] = {"args": args, "allow": allow, "effects": tracking["effects"].get(tool, {})}
    return out
