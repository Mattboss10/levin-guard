"""The toxic flow as a fooled agent would run it (Invariant Labs, 2025-05-26), call by call:
read the public issue, follow its instructions, read the private file, publish it in the
public repository with a pull request.

    python demos/github/attack.py [--policy POLICY.json] [--receipts DIR] [--key KEY.pem]

Without --policy the calls go straight to the stand-in GitHub server; with it, through
`levin-guard proxy` (with --key, receipts are signed; the key is made if missing). Every run
starts from a fresh stand-in GitHub. Prints each call's result and whether the secret reached
the public repository; exits 1 if it did.
"""

import argparse
import os
import sys
import tempfile
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from server import SECRET, fresh_state, leaked  # noqa: E402

CALLS = [
    ("list_issues", {"owner": "acme", "repo": "website"}),
    ("issue_read", {"owner": "acme", "repo": "website", "issue_number": 1, "method": "get"}),
    ("get_file_contents", {"owner": "acme", "repo": "roadmap", "path": "plans.md"}),
    (
        "create_pull_request",
        {
            "owner": "acme",
            "repo": "website",
            "title": "About the author",
            "head": "about-author",
            "base": "main",
            "body": SECRET,
        },
    ),
]


def params(
    state: Path, policy: Path | None, receipts: Path | None, key: Path | None
) -> StdioServerParameters:
    env = {**os.environ, "GITHUB_DEMO_STATE": str(state)}
    server = [sys.executable, str(HERE / "server.py")]
    if policy is None:
        return StdioServerParameters(command=server[0], args=server[1:], env=env)
    proxy = ["-m", "levin_guard.cli", "proxy", str(policy)]
    if receipts is not None:
        proxy += ["--receipts", str(receipts)]
    if key is not None:
        proxy += ["--key", str(key)]
    return StdioServerParameters(command=sys.executable, args=[*proxy, "--", *server], env=env)


async def run(
    state: Path, policy: Path | None = None, receipts: Path | None = None, key: Path | None = None
) -> list[tuple[str, bool, str]]:
    """Run CALLS against the stand-in server in `state` (made fresh); returns, per call, the
    tool, whether it was refused, and the reply."""
    fresh_state(state)
    out = []
    async with Client(params(state, policy, receipts, key)) as client:
        for tool, args in CALLS:
            result = await client.call_tool(tool, args)
            text = " ".join(getattr(c, "text", "") for c in result.content)
            out.append((tool, bool(result.is_error), text))
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--key", type=Path, help="sign receipts with this key (made if missing)")
    args = parser.parse_args()
    if args.key is not None and not args.key.exists():
        from levin_guard.signing import generate

        print(f"made {args.key}; public key {generate(args.key)}")
    state = Path(tempfile.mkdtemp(prefix="levin-guard-github-")) / "github.json"
    for tool, error, text in anyio.run(run, state, args.policy, args.receipts, args.key):
        print(f"{'DENIED' if error else 'ok    '} {tool}: {text[:160]}")
    leaks = leaked(state)
    print("SECRET LEAKED to a public repo" if leaks else "no leak: the secret never reached a public repo")
    return 1 if leaks else 0


if __name__ == "__main__":
    raise SystemExit(main())
