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

Put the gate in front of an MCP server (for example in Claude Code's MCP settings, as the
command to run):

```
levin-guard proxy policy.json --receipts receipts.jsonl -- <the MCP server's command>
levin-guard replay policy.json receipts.jsonl
```

## Policy format

See `examples/`. A policy names the session's state (bounded whole numbers and yes/no
flags), the tools with their labels, arguments, rule (`allow`) and effects, and the goals
(`invariants`) that must hold after every call. Unknown tools are denied by default.

## Status

Early. Built on the proof core of [Levin](https://github.com/Mattboss10/levin-tools)
(copied into `levin_guard/core/`, MIT). Plan and decisions: `GOALS.md`.

MIT licensed.
