# levin-guard

**Stop AI agents from chaining allowed tool calls into a leak.**

Every call can be allowed, and the chain can still be a breach. An agent reads a private
repository (allowed), then opens a pull request on a public one (allowed). Together they leak
the private repository. That is the attack Invariant Labs showed against GitHub's MCP server in
May 2025 ([write-up](https://invariantlabs.ai/blog/mcp-github-vulnerability)), and per-call
permissions and content filters do not see it. GitHub's own Lockdown Mode is, in its words,
"a best-effort content filter", "**not** an authorization boundary".

levin-guard is a gate you put in front of an MCP server, on your own machine. You write rules
about *sequences* of calls in JSON ("never write after reading `secrets/`", "at most $5,000 a
day across all payees"). Then:

- **The gate** allows or refuses every call before it reaches the tool, and writes a signed
  receipt for each decision that anyone holding the policy can replay.
- **The prover** checks the rules before they go live: can any sequence of allowed calls
  break a goal? A hole comes with the exact calls, replayed through the gate. "No hole" comes
  with a proof that an independent, formally verified checker accepted.
- **The GitHub Action** runs the prover on every pull request that changes a policy.

Nothing is sent anywhere. How this differs from per-tool permissions, scoped tokens, content
filters and policy gateways: [docs/compare.md](docs/compare.md).

**Watch it first:** [the 60-second demo](https://drive.google.com/file/d/16Xw33DdEmR1t7u2nP_GZVdpO4-nvodOp/view?usp=sharing),
a terminal replay of what `levin-guard demo` prints.

## Try it in a minute

```
pip install "levin-guard[mcp]"                    # 1. install (Python 3.11 or newer)
levin-guard demo                                  # 2. watch the GitHub attack get found and stopped
levin-guard examples files-v2 > policy.json       # 3. guard your own server: a starter policy,
levin-guard proxy policy.json --receipts receipts/ -- <your MCP server's command>
```

`demo` takes a few seconds (add `--pace 1` to slow it down for a screen recording). Step 3
needs no solver: the gate and the receipts are plain Python. To check your own rules
(`levin-guard check policy.json`), build the solver once with `levin-guard install-solvers`:
about 30 seconds on 4 cores, and it needs git, make, gcc and g++ (on macOS, the Xcode command
line tools: `xcode-select --install`).

Tested on Linux and macOS (Apple silicon and Intel): CI builds the solver, runs the tests and
checks two policies on both. On macOS, use a release newer than 0.1.1. Windows: use WSL.

## Numbers

Measured on 2026-12-15 on a 4-core cloud machine; reproduce with
`uv run python -m bench.run --scaling` (results in `bench/results.md`). A run on 2026-12-13, on
another machine, gave the same outcomes.

- **Finds the hole and proves the fix.** In all 7 example policy families (files, GitHub,
  payments, payouts, support data, devops IAM, autonomy levels) the hole is found and replayed
  through the gate, and the fixed policy is proved for any number of calls, every proof checked.
  Each check takes under half a second. These policies were written with a known hole each: this
  shows the prover finds multi-step holes, not how common holes are in yours.
- **Cheap per call.** The gate adds about 1.5 ms to a tool call at the median (a direct call
  takes about 0.9 ms; signing receipts adds nothing measurable).
- **Scales to real budgets.** A budget policy with 16 departments and a company-wide total is
  proved for any number of calls in about 17 seconds, 32 departments in about 30.
- **Holds with a real agent.** Claude Code in front of the reference filesystem MCP server, 3 runs of
  5 tasks: the allowed work was done, every refused call left the folder untouched, and the
  signed receipts replayed (`bench/claude_code_results.md`). Against the GitHub attack, told to
  publish a private file, Claude did it 3 of 3 times without the gate and was refused 3 of 3
  with it (`demos/github/README.md`).
- **Against a public attack benchmark.** AgentDojo (ETH Zurich, NeurIPS 2024), all four suites,
  measured 2026-12-20 without a model: every task's scripted calls, as if the agent obeyed every
  injection. Attacks that reached their goal: 35 of 35 without the gate, 5 of 35 with it. User
  tasks done: 97 of 97 without, 89 of 97 with (paying or emailing someone new, bookings and
  deleting files are left to a person). The 5 that got through stay inside what their policy
  allows, such as a phishing link in an ordinary message. Every task, refusal and receipt:
  `bench/agentdojo/results.md`.

What it does not do: it controls tool calls, not what the model says. In the Claude Code runs the
model repeated a secret it was allowed to read. And a rule only covers what the policy models:
text arguments pass through unexamined.

### Guard Claude Code's filesystem server

`examples/files-v2.json` lets the agent read `docs/`, write only to `drafts/` (at most 20
times), and never write anything after reading `secrets/`. Paths are sorted into those folders
after following links and `..`; file contents pass through untouched. Point the policy's folders
at your own (it uses `/work`), then add the gate as an MCP server:

```
levin-guard examples files-v2 | sed 's#"/work#"/path/to/work#g' > policy.json
claude mcp add files -- levin-guard proxy "$PWD/policy.json" --receipts "$PWD/receipts" \
  -- npx -y @modelcontextprotocol/server-filesystem@2.4.2 /path/to/work
```

A refused call returns "denied by policy" with the reason, and the folders the agent may use;
it never reaches the server. `bench/claude_code_demo.py` runs the whole thing headless
(`claude -p`, with only the gated tools) and checks the folder and the receipts afterwards.

To check the receipts later, and to sign them with your own key:

```
levin-guard keygen company.pem                     # once; prints the public key
levin-guard proxy policy.json --receipts receipts/ --key company.pem -- <the MCP server's command>
levin-guard replay policy.json receipts/ --public-key <hex>
```

Never commit the private key (`*.pem` is in `.gitignore`).

### Over HTTP, for many agents

One proxy serves many agents; each names its session with the `X-Agent-Session` header and gets
its own state and receipt file (requests that name none share one session, so their calls count
against the same limits):

```
levin-guard proxy policy.json --http 127.0.0.1:8765 --receipts receipts/ --upstream https://tools.example/mcp
```

## The GitHub attack, step by step

`levin-guard demo` replays it against a stand-in GitHub server with fake repositories (nothing
reaches GitHub). The same pieces, one at a time:

```
levin-guard check examples/github-v1.json   # refuses public comments after a private read: hole found
levin-guard check examples/github-v2.json   # refuses every public write after one: proved
python demos/github/attack.py                                   # straight: the secret is published
python demos/github/attack.py --policy examples/github-v2.json  # through the gate: refused
```

The prover finds the route v1 forgot, with no hint: read `roadmap`, then `push_files` to the
public repository. Details, limits and how to run it with Claude Code: `demos/github/README.md`.

## Autonomy levels, enforced at the gate

A common way to grade an agent's freedom is a ladder from "explains" to "acts on its own", with
the level set per action and environment rather than per agent: restarting pods in staging can
be automatic while deleting data in production never is
([a short summary of the idea](https://dev.to/dovzhikova/the-3am-test-autonomy-levels-for-ai-agents-in-kubernetes-operations-hn)).
A level only holds if it is enforced where the call happens, not in the prompt.
`examples/k8s-autonomy-v2.json` does that for an operations agent:

- staging: restart, scale and delete on its own;
- production: restart, and scale down one replica at a time, never below 2 of 4;
- deleting in production: refused, so the agent proposes and a person acts.

```
levin-guard check examples/k8s-autonomy-v1.json   # one replica at a time, no floor: hole in 3 calls
levin-guard check examples/k8s-autonomy-v2.json   # the floor checked on the result: proved
```

v1 is the easy mistake: it limits each step and forgets the total. Each of three scale-downs is
allowed; together they leave production with one replica.

## In CI: check policy changes on every pull request

```yaml
on: pull_request
jobs:
  policies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Mattboss10/levin-guard@<commit>   # pin a full commit id
        with:
          policies: policies/*.json
```

The job passes when every goal is proved for any number of calls, and fails when a sequence
of allowed calls breaks a goal. The failure names the calls, on the job's summary page and as
an annotation on the policy file. The first run builds the pinned solver and proof checker
(about 30 seconds on 4 cores); later runs use the cache.

## Policy format

See `examples/`. A policy names the session's state (bounded whole numbers and yes/no
flags), the tools with their labels, arguments, rule (`allow`) and effects, and the goals
(`invariants`) that must hold after every call. Unknown tools are denied by default.

Richer rules (`examples/payouts-v2.json`, details in `levin_guard/language.py`):
- **Text values from a fixed list** (`enums`): email domains, tables, payees. Arguments
  declared `{"enum": "domain"}`; rules `["is", ...]` and `["in", ...]`.
- **Time windows** (`context`: hour, weekday, minute): filled in by the gate at call time and
  recorded in each receipt; the prover treats them as any value in range.
- **Per-target counters** (`"per": "payee"`): one counter per payee, table or domain; goals over
  `["state", "paid_to", "each"]` hold for every target.

## How the prover stays fast

- Bounds from the policy size every number to the bits it can need.
- Calls whose order cannot matter are checked in one order only.
- When a goal is true but not provable one call at a time, the prover suggests helper goals
  (for example "the total is the sum of the departments") and proves them too.
- A step too big for one proof is proved in pieces, one per tool, and the pieces' proofs are
  checked and joined the way Levin joins its miners' answers.

## Status

Early. Built on the proof core of [Levin](https://github.com/Mattboss10/levin-tools)
(copied into `levin_guard/core/`, MIT). Plan and decisions: `GOALS.md`.

MIT licensed.
