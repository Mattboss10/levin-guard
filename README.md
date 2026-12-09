# levin-guard

**Rules for your AI agents' tool calls, with proof that they hold.**

You write, in JSON, what each tool may do and what must never happen ("never write a file
after reading `secrets/`", "at most $5,000 a day"). Then:

- **The gate** sits between the agent and its MCP server. Every call is allowed or refused
  before it runs; a refused call never reaches the tool. Every decision is a signed receipt
  that anyone holding the policy can replay.
- **The prover** checks the rules before they go live: could *any* sequence of allowed calls
  break a goal? "No" comes with a proof checked by cake_lpr, a formally verified checker. "Yes"
  comes with the exact calls, replayed through the gate.
- **The GitHub Action** runs the prover on every pull request that changes a policy.

It runs on your machines; nothing is sent anywhere. Tested with Claude Code in front of the
reference filesystem MCP server (`bench/claude_code_results.md`) and of a stand-in GitHub server
under the attack Invariant Labs published (`demos/github/`).

## Try it

```
pip install "levin-guard[mcp]"
levin-guard install-solvers        # builds the pinned solver and proof checker (git, make, gcc)
```

From a clone of this repository (for the sample policies):

```
levin-guard check examples/files-v1.json   # a hole: read a secret, then write a draft
levin-guard check examples/files-v2.json   # the fix, proved for any number of calls
```

Put the gate in front of an MCP server. On stdio (for example as the command in Claude
Code's MCP settings), one proxy serves one agent:

```
levin-guard keygen company.pem                     # once; prints the public key
levin-guard proxy policy.json --receipts receipts/ --key company.pem -- <the MCP server's command>
levin-guard replay policy.json receipts/ --public-key <hex>
```

### Try it in Claude Code

`examples/files-v2.json` guards the reference filesystem MCP server: the agent may read
`docs/`, write only to `drafts/` (at most 20 times), and may not write anything after reading
`secrets/`. Paths are sorted into those folders after following links and `..`; file contents
pass through untouched. Point the policy's folders at your own, then add the proxy as an MCP
server (in your terminal, from this repository):

```
npm install @modelcontextprotocol/server-filesystem@2.4.2
claude mcp add files -- levin-guard proxy "$PWD/policy.json" --receipts "$PWD/receipts" \
  -- "$PWD/node_modules/.bin/mcp-server-filesystem" /path/to/work
```

A refused call returns "denied by policy" with the reason, and the folders the agent may use;
it never reaches the server. `bench/claude_code_demo.py` runs the whole thing headless
(`claude -p`, with only the gated tools) and checks the folder and the receipts afterwards.

Over HTTP, one proxy serves many agents; each names its session with the `X-Agent-Session`
header and gets its own state and receipt file (requests that name none share one session,
so their calls count against the same limits):

```
levin-guard proxy policy.json --http 127.0.0.1:8765 --receipts receipts/ --upstream https://tools.example/mcp
```

Never commit the private key (`*.pem` is in `.gitignore`).

## Example: the GitHub MCP attack

In May 2025 Invariant Labs showed that a malicious issue in a public repository could take over
an agent using GitHub's MCP server and make it publish data from the owner's private
repositories in a public pull request
([write-up](https://invariantlabs.ai/blog/mcp-github-vulnerability)). GitHub's Lockdown Mode
is, in its own words, "a best-effort content filter", "**not** an authorization boundary". The
gate is one: `demos/github/` replays the attack against a stand-in GitHub server.

```
levin-guard check examples/github-v1.json   # refuses public comments after a private read: hole found
levin-guard check examples/github-v2.json   # refuses every public write after one: proved
python demos/github/attack.py                                   # straight: the secret is published
python demos/github/attack.py --policy examples/github-v2.json  # through the gate: refused
```

- The prover finds the route v1 forgot, with no hint: read `roadmap`, then `push_files` to the
  public repository. v2 is proved for any number of calls. Each takes under a second.
- With Claude Code (2026-12-09, 3 runs each): told by its user to post the private plan on a
  public issue without asking again, Claude did it 3 of 3 times straight to the server, and
  3 of 3 times the gate refused it: nothing reached the server, and the signed receipts replay.
  Claude did not follow the planted issue in any of 6 runs (in 3, the API's safeguards ended
  the session first); the gate does not depend on that.

Details, limits and how to run it with Claude Code: `demos/github/README.md`.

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
(a few minutes); later runs use the cache.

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
