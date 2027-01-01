"""levin-guard: check a policy, replay receipts, or put the gate in front of an MCP server.

levin-guard check POLICY.json [--steps 8] [--proofs DIR] [-v]
    Could any sequence of calls the rules allow break a goal? Exit 0: proved for any
    number of calls (or up to --steps); 1: a hole, with the calls that break the goal;
    2: no answer or a broken policy. Every answer is checked before it is printed.
levin-guard replay POLICY.json RECEIPTS.jsonl
    Recheck every decision in a receipt file. Exit 0 if all replay, 1 if not.
levin-guard install-solvers
    Build the pinned solver (CaDiCaL) and proof checker (cake_lpr) that `check` uses, into
    ~/.levin-guard-tools (or $LEVIN_TOOLS_DIR). Needs git, make, gcc and g++ (macOS: the
    Xcode command line tools, `xcode-select --install`).
levin-guard examples [NAME]
    List the sample policies, or print one (levin-guard examples files-v2 > policy.json).
levin-guard demo [--pace 1] [--keep DIR]
    The GitHub MCP attack, found, stopped and receipted, in about a minute, on this machine.
levin-guard proxy POLICY.json [--receipts FILE] -- COMMAND [ARGS...]
    Serve an MCP server on stdin/stdout that forwards to the MCP server started by
    COMMAND, through the gate.

After its first check or demo in a terminal, levin-guard asks once for a GitHub star
(never in CI or when its output is read by a program; LEVIN_GUARD_NO_STAR=1 turns it off).
"""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from levin_guard.language import normalize
from levin_guard.policy import PolicyError, read_receipts, replay, validate


def load_policy(path: Path) -> dict[str, Any]:
    policy = json.loads(path.read_text())
    validate(normalize(policy))
    return policy


def _check(args: argparse.Namespace) -> int:
    from levin_guard.prover import analyse, encode
    from levin_guard.report import describe

    policy = load_policy(args.policy)
    report = analyse(policy, args.steps)
    verdict = report["verdict"]
    for line in describe(report, args.verbose):
        print(line)
    if args.proofs is not None and verdict.startswith("proved"):
        args.proofs.mkdir(parents=True, exist_ok=True)
        from levin_guard.core.dimacs import serialize_cnf

        # The formulas, so anyone can re-run a solver and the checker on them.
        for k in range(1, args.steps + 1):
            (args.proofs / f"bounded-{k}.cnf").write_bytes(serialize_cnf(encode(policy, k).cnf))
        (args.proofs / "induction.cnf").write_bytes(serialize_cnf(encode(policy, 1, start="invariant").cnf))
    if verdict.startswith("proved") or verdict == "hole found":  # the check did its job
        from levin_guard.thanks import maybe_ask

        maybe_ask()
    if verdict.startswith("proved"):
        return 0
    return 1 if verdict == "hole found" else 2


def _replay(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    files = sorted(args.receipts.glob("*.jsonl")) if args.receipts.is_dir() else [args.receipts]
    all_ok = True
    for path in files:
        ok, why = replay(policy, read_receipts(path), args.public_key)
        print(f"{path.name}: {why}")
        all_ok = all_ok and ok
    return 0 if all_ok and files else 1


def _needs_extra(command: str, missing: ModuleNotFoundError) -> int:
    """`pip install levin-guard` without the extra gives the check and replay commands; the
    proxy, the demo and signing need it. Say so in one line instead of a traceback."""
    print(
        f'levin-guard {command} needs the MCP extra: pip install "levin-guard[mcp]" '
        f"(missing: {missing.name})",
        file=sys.stderr,
    )
    return 2


def _keygen(args: argparse.Namespace) -> int:
    try:
        from levin_guard.signing import generate
    except ModuleNotFoundError as missing:
        return _needs_extra("keygen", missing)

    public = generate(args.key)
    print(f"private key written to {args.key} (keep it secret; never commit it)")
    print(f"public key: {public}")
    return 0


def _install(args: argparse.Namespace) -> int:
    import subprocess

    here = Path(__file__).resolve().parent
    # In a checkout: tools/ at the top; installed from a wheel: a copy inside the package.
    places = [here.parent / "tools", here / "_tools" / "tools"]
    script = next((p / "install_solvers.sh" for p in places if (p / "install_solvers.sh").is_file()), None)
    if script is None:
        print("levin-guard: install_solvers.sh is missing from this installation", file=sys.stderr)
        return 2
    env = dict(os.environ)
    env.setdefault("LEVIN_TOOLS_DIR", str(Path.home() / ".levin-guard-tools"))
    return subprocess.run(["bash", str(script), "cadical", "cake_lpr"], env=env, check=False).returncode


def _examples_dir() -> Path:
    here = Path(__file__).resolve().parent
    for candidate in (here.parent / "examples", here / "_examples"):  # a checkout, or an installed copy
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError("the sample policies are missing from this installation")


def _examples(args: argparse.Namespace) -> int:
    folder = _examples_dir()
    if args.name is None:
        for path in sorted(folder.glob("*.json")):
            print(path.stem)
        print("\nNAME-v1 has a hole and NAME-v2 is the fix. To start from one:")
        print("  levin-guard examples files-v2 > policy.json")
        return 0
    path = folder / f"{args.name.removesuffix('.json')}.json"
    if not path.is_file():
        print(
            f"levin-guard: no sample policy named {args.name}; `levin-guard examples` lists them",
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(path.read_text())
    return 0


def _demo(args: argparse.Namespace) -> int:
    try:
        from levin_guard.demo import run
    except ModuleNotFoundError as missing:
        return _needs_extra("demo", missing)

    code = run(args.pace, args.keep)
    if code == 0:
        from levin_guard.thanks import maybe_ask

        maybe_ask()
    return code


def _proxy(args: argparse.Namespace) -> int:
    try:
        import anyio

        from levin_guard.proxy import run_http, run_stdio
    except ModuleNotFoundError as missing:
        return _needs_extra("proxy", missing)

    if not args.command and not args.upstream:
        print("levin-guard proxy: give the MCP server's command after --, or --upstream URL", file=sys.stderr)
        return 2
    if args.upstream:
        upstream: object = args.upstream
    else:
        from mcp import StdioServerParameters

        # The host started the proxy with the environment meant for the real server: pass it
        # on (the SDK would otherwise give the server only a minimal environment).
        upstream = StdioServerParameters(command=args.command[0], args=args.command[1:], env=dict(os.environ))
    signer = None
    if args.key is not None:
        from levin_guard.signing import Signer

        signer = Signer.load(args.key)
    policy = load_policy(args.policy)
    if args.http:
        host, _, port = args.http.rpartition(":")
        anyio.run(run_http, policy, upstream, args.receipts, host or "127.0.0.1", int(port), signer)
    else:
        anyio.run(run_stdio, policy, upstream, args.receipts, signer)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="levin-guard", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command_name", required=True)
    c = sub.add_parser("check", help="prove a policy's goals, or show the calls that break one")
    c.add_argument("policy", type=Path)
    c.add_argument("--steps", type=int, default=8, help="longest sequence checked before induction")
    c.add_argument("--proofs", type=Path, help="write the checked formulas here")
    c.add_argument("-v", "--verbose", action="store_true", help="show every proof and its solver time")
    c.set_defaults(run=_check)
    r = sub.add_parser("replay", help="recheck every decision in a receipt file or folder")
    r.add_argument("policy", type=Path)
    r.add_argument("receipts", type=Path)
    r.add_argument("--public-key", help="require every receipt to be signed by this key (hex)")
    r.set_defaults(run=_replay)
    k = sub.add_parser("keygen", help="make a signing key for receipts")
    k.add_argument("key", type=Path)
    k.set_defaults(run=_keygen)
    i = sub.add_parser("install-solvers", help="build the pinned solver and proof checker for check")
    i.set_defaults(run=_install)
    e = sub.add_parser("examples", help="list the sample policies, or print one to start from")
    e.add_argument("name", nargs="?", help="a sample policy, for example files-v2")
    e.set_defaults(run=_examples)
    d = sub.add_parser(
        "demo", help="run the GitHub MCP attack demo: find the hole, stop it, replay the receipts"
    )
    d.add_argument(
        "--pace", type=float, default=0.0, help="stretch the pauses by this factor (1 is about a minute)"
    )
    d.add_argument("--keep", type=Path, help="keep the policies, key and receipts in this folder")
    d.set_defaults(run=_demo)
    p = sub.add_parser("proxy", help="serve the gate in front of an MCP server")
    p.add_argument("policy", type=Path)
    p.add_argument("--receipts", type=Path, help="folder for receipts, one file per agent session")
    p.add_argument("--key", type=Path, help="sign every receipt with this Ed25519 key (see keygen)")
    p.add_argument("--http", help="serve over HTTP at HOST:PORT (path /mcp) instead of stdio")
    p.add_argument("--upstream", help="the real MCP server's URL, instead of a command after --")
    p.set_defaults(run=_proxy)
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:  # proxy: everything after -- is the MCP server's command
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1 :]
    args = parser.parse_args(argv)
    args.command = command
    try:
        return int(args.run(args))
    except (PolicyError, json.JSONDecodeError, FileNotFoundError) as e:
        print(f"levin-guard: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
