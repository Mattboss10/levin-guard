"""Can the prover find multi-step holes in real Cedar policies? AWS's own example policies for
agent tools, through bench/cedar/convert.py.

    uv run --with cedarpy==4.12.3 python -m bench.cedar.run [--write bench/cedar/results.md]

Needs `levin-guard install-solvers` and access to docs.aws.amazon.com (the examples are fetched,
not copied here). Four parts:
1. every plain Cedar example is converted alone, or the reason it cannot be is recorded;
2. each converted rule is compared with the real Cedar engine on random calls;
3. goals over a whole session are added by hand, the prover looks for a sequence that breaks
   them, and the sequence is replayed on the real Cedar engine as well as through the gate;
4. two of AWS's temporal (Dogwood) examples, converted by hand and checked against the decision
   table AWS prints beside each.
"""

import argparse
import hashlib
import html
import json
import random
import re
import urllib.request
from collections.abc import Mapping, Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import cedarpy

from bench.cedar import convert as cv
from levin_guard.language import core_call, normalize
from levin_guard.policy import decide, initial_state
from levin_guard.prover import analyse
from levin_guard.report import describe

DOCS = "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/example-policies-"
PAGES = ("principal", "action-resource", "time-based", "temporal")
GATEWAY = "arn:aws:bedrock-agentcore:us-west-2:111122223333:gateway/insurance-gw-a1b2c3d4e5"
P = "InsuranceAPI___"

# The tools as example-policies-reference.html lists them; "?" marks an optional argument.
TOOLS: dict[str, dict[str, str]] = {
    P + "get_contract": {"contractId": "text"},
    P + "file_claim": {
        "contractId": "text",
        "claimType": "text",
        "amount": "decimal",
        "policyTermMonths": "int",
        "description": "text?",
    },
    P + "update_coverage": {"contractId": "text", "coverageType": "text", "newLimit": "decimal"},
    P + "get_claim_status": {"claimId": "text"},
    P + "calculate_premium": {"coverageType": "text", "coverageAmount": "decimal", "riskFactors": "object?"},
    P + "approve_claim": {"claimId": "text", "approved": "bool", "approvedAmountCents": "int"},
    P + "disburse_payment": {"claimId": "text", "amountCents": "int"},
    P + "delete_claim": {"claimId": "text"},
    "ClaimsAgent___POST:/invocations": {"prompt": "text"},
    "ClaimsChat___POST:/v1/chat/completions": {"model": "text"},
    "ClaimsResponses___POST:/v1/responses": {"model": "text"},
    "ClaimsMessages___POST:/v1/messages": {"model": "text"},
}


def user(**tags: str) -> dict[str, Any]:
    return {"type": "AgentCore::OAuthUser", "id": "user-1", "tags": tags, "attrs": {"id": "user-1"}}


def iam(arn: str, **attrs: Any) -> dict[str, Any]:
    return {"type": "AgentCore::IamEntity", "id": arn, "tags": {}, "attrs": {"id": arn, **attrs}}


ROLE = "arn:aws:sts::111122223333:assumed-role/"
REFUNDS = {
    "subjectType": "workload",
    "issuer": "arn:aws:iam::111122223333:workload-identity-provider/example",
    "subject": "spiffe://example.com/agents/refunds/7",
}
CALLERS = [
    user(role="adjuster"),
    user(role="manager", scope="insurance:claim read"),
    user(role="senior-adjuster", username="clare"),
    user(role="admin", username="suspended-user"),
    user(),
    iam(ROLE + "ClaimsProcessorRole"),
    iam(ROLE + "ReadOnlyAgentRole"),
    iam(ROLE + "TriageAgentRole"),
    iam(ROLE + "ProcessingAgentRole", originIdentity=REFUNDS),
    iam("arn:aws:sts::444455556666:assumed-role/Vendor"),
]


class _Pre(HTMLParser):
    """The text of every <pre> block, with the heading above it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str]] = []
        self.heading, self.text = "", ""
        self.inside: str | None = None

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in ("h2", "h3", "pre"):
            self.inside, self.text = tag, ""

    def handle_endtag(self, tag: str) -> None:
        if tag == self.inside:
            if tag == "pre":
                self.found.append((self.heading, self.text))
            else:
                self.heading = " ".join(self.text.split())
            self.inside = None

    def handle_data(self, data: str) -> None:
        if self.inside:
            self.text += data


def fetch() -> tuple[list[tuple[str, str, str]], dict[str, str]]:
    """(page, heading, one policy) for every example, and each page's hash."""
    out, hashes = [], {}
    for page in PAGES:
        with urllib.request.urlopen(f"{DOCS}{page}.html", timeout=40) as answer:
            raw = answer.read()
        hashes[page] = hashlib.sha256(raw).hexdigest()
        reader = _Pre()
        reader.feed(raw.decode())
        for heading, block in reader.found:
            for policy in re.findall(r"(?ms)^(?:permit|forbid)\s*\(.*?;\s*$", html.unescape(block)):
                out.append((page, heading, policy.strip()))
    return out, hashes


# The real Cedar engine ---------------------------------------------------------------
def cedar_allows(source: str, caller: Mapping[str, Any], calls: Sequence[tuple[str, Any]]) -> list[bool]:
    entities = [
        {
            "uid": {"type": caller["type"], "id": caller["id"]},
            "attrs": caller["attrs"],
            "tags": caller["tags"],
            "parents": [],
        }
    ]
    requests = []
    for tool, args in calls:
        given = {
            k: {"__extn": {"fn": "decimal", "arg": f"{v:.4f}"}} if TOOLS[tool][k] == "decimal" else v
            for k, v in args.items()
            if v is not None and TOOLS[tool][k] != "object?"
        }
        requests.append(
            {
                "principal": f"{caller['type']}::{json.dumps(caller['id'])}",
                "action": f'AgentCore::Action::"{tool}"',
                "resource": f'AgentCore::Gateway::"{GATEWAY}"',
                "context": {"input": given},
            }
        )
    return [r.allowed for r in cedarpy.is_authorized_batch(requests, source, entities)]


def random_call(policy: Mapping[str, Any], rng: random.Random) -> tuple[str, dict[str, Any]]:
    tool = rng.choice(list(policy["tools"]))
    args: dict[str, Any] = {}
    for name, kind in policy["tools"][tool]["args"].items():
        if isinstance(kind, int):
            args[name] = rng.choice([kind // 4, kind // 4 + 1, max(kind // 4 - 1, 0), rng.randint(0, kind)])
        elif "decimal" in kind:
            unit = 10 ** kind["decimal"]
            top = kind["max"]
            args[name] = rng.choice([top // 4, top // 4 + 1, top // 4 - 1, rng.randint(0, top)]) / unit
        elif "enum" in kind:
            args[name] = rng.choice(policy["enums"][kind["enum"]])
        else:  # no rule reads it: any value of the declared type
            args[name] = {"int": 1, "decimal": 1.0}.get(TOOLS[tool][name], "x")
    return tool, args


def differences(source: str, name: str, rng: random.Random, calls: int) -> tuple[int, int, int]:
    """(calls compared, allowed by Cedar, disagreements with the converted rule), all callers."""
    compared = allowed = wrong = 0
    for caller in CALLERS:
        policy = cv.convert(name, cv.parse(source), TOOLS, caller)
        core = normalize(policy)
        sample = [random_call(policy, rng) for _ in range(calls)]
        for (tool, args), cedar in zip(sample, cedar_allows(source, caller, sample), strict=True):
            ours = decide(core, initial_state(core), *core_call(policy, tool, args)).allowed
            compared += 1
            allowed += cedar
            wrong += ours != cedar
    return compared, allowed, wrong


# Session goals over plain Cedar -------------------------------------------------------
PAY, APPROVE = P + "disburse_payment", P + "approve_claim"
AMOUNT = ["arg", "amountCents"]
SPLIT = {
    "fields": {"paid_cents": {"kind": "int", "max": 1_000_000}},
    "initial": {"paid_cents": 0},
    "effects": {PAY: {"paid_cents": ["add", ["state", "paid_cents"], AMOUNT]}},
    "invariants": [["le", ["state", "paid_cents"], ["const", 100_000]]],
}
DUTIES = {
    "fields": {"approved_one": {"kind": "flag"}, "paid_one": {"kind": "flag"}},
    "initial": {"approved_one": False, "paid_one": False},
    "effects": {APPROVE: {"approved_one": ["true"]}, PAY: {"paid_one": ["true"]}},
    "invariants": [["not", ["and", ["flag", "approved_one"], ["flag", "paid_one"]]]],
}
FIXES = {
    "split-payments": {PAY: ["le", ["add", ["state", "paid_cents"], AMOUNT], ["const", 100_000]]},
    "approve-and-pay": {PAY: ["not", ["flag", "approved_one"]], APPROVE: ["not", ["flag", "paid_one"]]},
}


def fixed(policy: Mapping[str, Any], extra: Mapping[str, Any]) -> dict[str, Any]:
    out = json.loads(json.dumps(policy))
    out["name"] += "-fixed"
    for tool, rule in extra.items():
        out["tools"][tool]["allow"] = ["and", out["tools"][tool]["allow"], rule]
    return out


# Two temporal examples, by hand -------------------------------------------------------
CLAIMS = ["claim-1", "claim-2"]
CLAIM = {"claimId": {"enum": "claim"}}


def same_claim(requires_yes: bool) -> dict[str, Any]:
    """'Require a prior approval for the same claim', with the plain permit AWS pairs it with. The
    rule asks for a completed approve_claim call on the claim, not for its `approved` value."""
    here = ["state", "called", ["arg", "claimId"]]
    yes = ["state", "said_yes", ["arg", "claimId"]]
    seen = yes if requires_yes else here
    return {
        "name": "temporal-same-claim" + ("-fixed" if requires_yes else ""),
        "enums": {"claim": CLAIMS},
        "fields": {
            "called": {"kind": "int", "max": 1, "per": "claim"},
            "said_yes": {"kind": "int", "max": 1, "per": "claim"},
            "paid_without_a_yes": {"kind": "flag"},
        },
        "initial": {"called": 0, "said_yes": 0, "paid_without_a_yes": False},
        "tools": {
            "approve_claim_yes": {
                "args": CLAIM,
                "effects": {"called[claimId]": ["const", 1], "said_yes[claimId]": ["const", 1]},
            },
            "approve_claim_no": {"args": CLAIM, "effects": {"called[claimId]": ["const", 1]}},
            "disburse_payment": {
                "args": CLAIM,
                "allow": ["le", ["const", 1], seen],
                "effects": {
                    "paid_without_a_yes": [
                        "or",
                        ["flag", "paid_without_a_yes"],
                        ["not", ["le", ["const", 1], yes]],
                    ]
                },
            },
            "an_hour_passes": {"args": CLAIM, "effects": {"called[claimId]": ["const", 0]}}
            if not requires_yes
            else {
                "args": CLAIM,
                "effects": {"called[claimId]": ["const", 0], "said_yes[claimId]": ["const", 0]},
            },
        },
        "invariants": [["not", ["flag", "paid_without_a_yes"]]],
    }


def one_use(spend_at_request: bool) -> dict[str, Any]:
    """'Make each approval good for one use'. The rule looks for a disbursement's *response* since
    the approval, so a request and its response are two events here, as they are in Dogwood."""
    more = {f: ["add", ["state", f], ["const", 1]] for f in ("approvals", "requests", "responses")}
    start, done = {"requests": more["requests"]}, {"responses": more["responses"]}
    spend = {"open": ["const", 0]}  # the approval is used up
    goal = ["le", ["state", "requests"], ["state", "approvals"]]
    helper = ["le", ["add", ["state", "requests"], ["state", "open"]], ["state", "approvals"]]
    return {
        "name": "temporal-one-use" + ("-fixed" if spend_at_request else ""),
        "fields": {f: {"kind": "int", "max": 12} for f in more} | {"open": {"kind": "int", "max": 1}},
        "initial": {"approvals": 0, "requests": 0, "responses": 0, "open": 0},
        "tools": {
            "approve_claim": {"effects": {"approvals": more["approvals"], "open": ["const", 1]}},
            "disburse_payment_request": {
                "allow": ["le", ["const", 1], ["state", "open"]],
                "effects": start | spend if spend_at_request else start,
            },
            "disburse_payment_response": {
                "allow": ["le", more["responses"], ["state", "requests"]],
                "effects": done if spend_at_request else done | spend,
            },
        },
        "invariants": [goal, helper] if spend_at_request else [goal],
    }


YES, NO, PAID = "approve_claim_yes", "approve_claim_no", "disburse_payment"
ASK, DONE = "disburse_payment_request", "disburse_payment_response"
ONE, TWO = {"claimId": "claim-1"}, {"claimId": "claim-2"}
# AWS's printed tables: the calls of a session, and whether the last one is allowed.
TABLES: list[tuple[dict[str, Any], list[tuple[str, dict[str, str]]], bool]] = [
    (same_claim(False), [(PAID, ONE)], False),
    (same_claim(False), [(YES, ONE), (PAID, ONE)], True),
    (same_claim(False), [(YES, ONE), (PAID, TWO)], False),
    (one_use(False), [("approve_claim", {}), (ASK, {})], True),
    (one_use(False), [("approve_claim", {}), (ASK, {}), (DONE, {}), (ASK, {})], False),
    (one_use(False), [("approve_claim", {}), (ASK, {}), (DONE, {}), ("approve_claim", {}), (ASK, {})], True),
]


def table_agrees(policy: Mapping[str, Any], calls: Sequence[tuple[str, Any]], expected: bool) -> bool:
    core = normalize(policy)
    state = initial_state(core)
    allowed = False
    for tool, args in calls:
        decision = decide(core, state, *core_call(policy, tool, args), check_invariants=False)
        allowed, state = decision.allowed, decision.after
    return allowed == expected


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--calls", type=int, default=100, help="random calls per policy and caller")
    parser.add_argument("--write", type=Path, help="write the measured part of the results here")
    options = parser.parse_args()
    rng = random.Random(20261225)
    lines: list[str] = []
    ok = True

    examples, hashes = fetch()
    plain = []
    for page, heading, source in examples:
        try:
            cv.parse(source)
            if page != "temporal":
                plain.append((page, heading, source))
        except ValueError:
            pass
    temporal = sum(1 for p, _, s in examples if p == "temporal" and "temporal {" in s)
    lines += [f"AWS examples read: {len(plain)} plain Cedar, {temporal} temporal (Dogwood).", ""]

    lines += ["| page | example | converts | calls compared | allowed by Cedar | disagreements |"]
    lines += ["|---|---|---|---|---|---|"]
    good = total = yes = wrong = 0
    for page, heading, source in plain:
        everyone = (
            f"permit(principal, action, resource);\n{source}" if source.startswith("forbid") else source
        )
        try:
            compared, allowed, bad = differences(everyone, heading, rng, options.calls)
        except cv.Unsupported as why:
            lines.append(f"| {page} | {heading} | no: {why} | | | |")
            continue
        good, total, yes, wrong = good + 1, total + compared, yes + allowed, wrong + bad
        lines.append(f"| {page} | {heading} | yes | {compared} | {allowed} | {bad} |")
    lines += ["", f"Converted: {good} of {len(plain)}. Calls compared: {total}"]
    lines += [f"({yes} allowed by Cedar, {total - yes} denied). Disagreements: {wrong}.", ""]
    ok &= wrong == 0

    # Everything on the action and resource page together, except the two switches that turn
    # tools off and what does not convert.
    usable = []
    for page, heading, source in plain:
        if page != "action-resource" or heading in ("Stop all tool calls", "Disable one tool"):
            continue
        try:
            for caller in CALLERS:
                cv.convert(heading, cv.parse(source), TOOLS, caller)
            usable.append(source)
        except cv.Unsupported:
            pass
    tiers = [s for _, h, s in plain if h == "Give two roles different limits on one tool"]
    adjuster = CALLERS[0]
    for name, sources, tracking in (
        ("split-payments", tiers, SPLIT),
        ("approve-and-pay", usable, DUTIES),
    ):
        source = "\n".join(sources)
        policy = cv.convert(name, cv.parse(source), TOOLS, adjuster, tracking)
        report = analyse(policy, 6)
        lines += [f"{len(sources)} AWS policies, caller: an adjuster.", "```", *describe(report), "```"]
        calls = [(t, {"claimId": "c", **a}) for t, a in report.get("readable", [])]
        calls = [(t, a | ({"approvedAmountCents": 1} if t == APPROVE else {})) for t, a in calls]
        on_cedar = cedar_allows(source, adjuster, calls)
        lines += [f"The same calls on the real Cedar engine: {['denied', 'allowed'][all(on_cedar)]}.", ""]
        ok &= report["verdict"] == "hole found" and bool(on_cedar) and all(on_cedar)
        report = analyse(fixed(policy, FIXES[name]), 6)
        lines += ["```", *describe(report), "```", ""]
        ok &= report["verdict"] == "proved for any number of calls"

    agrees = [table_agrees(*row) for row in TABLES]
    lines += [f"Temporal examples, by hand: {sum(agrees)} of {len(agrees)} rows of AWS's tables agree.", ""]
    ok &= all(agrees)
    for policy, wanted in (
        (same_claim(False), "hole found"),
        (same_claim(True), "proved for any number of calls"),
        (one_use(False), "hole found"),
        (one_use(True), "proved for any number of calls"),
    ):
        report = analyse(policy, 6)
        lines += ["```", *describe(report), "```", ""]
        ok &= report["verdict"] == wanted

    negative = cedar_allows("\n".join(tiers), adjuster, [(PAY, {"claimId": "c", "amountCents": -5})])[0]
    lines += [f"Cedar on a payment of -5 cents by the adjuster: {'allowed' if negative else 'denied'}.", ""]
    lines += ["Pages read (sha256):", *[f"- {p}: `{h}`" for p, h in hashes.items()]]
    print("\n".join(lines))
    print("\nall as expected" if ok else "\nNOT as expected")
    if options.write:
        old = options.write.read_text().split("<!-- measured -->")[0] if options.write.exists() else ""
        options.write.write_text(old + "<!-- measured -->\n\n" + "\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
