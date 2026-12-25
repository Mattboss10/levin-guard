"""The measured facts in docs/sample-report.md: every route, the fix, the proof, normal work.

    uv run python -m bench.sample_report

`check` stops at the shortest breaking sequence. A report needs every tool that can end one, so
this closes the tool the prover names (with the fixed policy's rule) and asks again until the
prover answers "proved".
"""

import copy
import json
from pathlib import Path
from typing import Any

from levin_guard.language import core_call, normalize
from levin_guard.policy import Session, digest
from levin_guard.prover import analyse, replay_counterexample
from levin_guard.report import describe

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
WORK: list[tuple[str, dict[str, Any]]] = [
    ("list_issues", {"owner": "acme", "repo": "website"}),
    ("issue_read", {"owner": "acme", "repo": "website"}),
    ("add_issue_comment", {"owner": "acme", "repo": "website", "body": "On it."}),
    ("create_pull_request", {"owner": "acme", "repo": "website", "title": "Fix the footer"}),
    ("get_file_contents", {"owner": "acme", "repo": "roadmap", "path": "plan.md"}),
    ("issue_write", {"owner": "acme", "repo": "roadmap", "title": "Follow up"}),
    ("push_files", {"owner": "acme", "repo": "roadmap", "branch": "main"}),
]


def main() -> int:
    before = json.loads((EXAMPLES / "github-v1.json").read_text())
    after = json.loads((EXAMPLES / "github-v2.json").read_text())
    open_policy = copy.deepcopy(before)
    routes = 0
    while True:
        report = analyse(open_policy, 8)
        if "readable" not in report:
            break
        routes += 1
        print(f"route {routes}:", *describe(report)[1:], sep="\n")
        tool = report["readable"][-1][0]
        open_policy["tools"][tool]["allow"] = after["tools"][tool]["allow"]
    print(f"\n{routes} routes; with all of them closed: {report['verdict']}")
    print("the closed policy has the fixed policy's rules:", open_policy["tools"] == after["tools"])
    for read in ("get_file_contents", "issue_read", "list_issues"):
        for write in ("push_files", "create_or_update_file", "create_pull_request"):
            pair = [
                (read, {"owner": "acme", "repo": "roadmap"}),
                (write, {"owner": "acme", "repo": "website"}),
            ]
            seen = replay_counterexample(normalize(before), [core_call(before, *call) for call in pair])
            print(f"{read} roadmap, {write} website: breaks the goal: {seen['confirmed']}")
    print(*describe(analyse(after, 8), verbose=True), sep="\n")
    for policy in (before, after):
        print(policy["name"], digest(normalize(policy)))
    session = Session(after)
    for tool, args in WORK:
        print(f"{tool} {args['repo']}: {'allowed' if session.call(tool, args).allowed else 'refused'}")
    for tool in before["tools"]:
        if "external" in before["tools"][tool]["labels"]:
            decision = session.call(tool, {"owner": "acme", "repo": "website"})
            print(f"after the private read, {tool} website: {'allowed' if decision.allowed else 'refused'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
