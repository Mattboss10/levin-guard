# levin-guard

A proof-checked policy gate for AI agents' tool calls. You write your company's rules and
goals for each tool once (plain JSON). Then:

- **The gate** checks every tool call before it runs: is the tool allowed, are the arguments
  in range, does the rule allow it given what happened earlier in the session, and would
  every goal still hold? It answers in microseconds and writes a receipt that anyone holding
  the policy can replay.
- **The prover** checks the rules before they go live: could *any* sequence of allowed calls
  break a goal? A "no" comes with a proof checked by cake_lpr, a formally verified checker.
  A "yes" comes with the exact calls, replayed through the gate.

Everything runs on your machines. Nothing is sent anywhere.

## Try it

```
uv sync --extra dev
tools/install_solvers.sh cadical cake_lpr        # pinned solver and proof checker -> .tools/bin
uv run levin-guard check examples/payments-v1.json   # a hole: the calls that break the daily limit
uv run levin-guard check examples/payments-v2.json   # the fix, proved for any number of calls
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
claude mcp add files -- uv --directory "$PWD" run levin-guard proxy policy.json \
  --receipts receipts/ -- "$PWD/node_modules/.bin/mcp-server-filesystem" /path/to/work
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
