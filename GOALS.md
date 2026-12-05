# levin-guard: goals, state and plan

Read this first, every session. The owner's Claude sessions keep in step through this file.

## Goal (DRAFT: the owner writes the final version)
An open-source, self-hosted gate for AI agents' tool calls, with machine-checked evidence:
- G1. Every "no bad sequence exists" is an LRAT proof accepted by cake_lpr; every "this
  sequence breaks a goal" is replayed through the gate. Nothing the solver says is trusted.
- G2. Every gate decision is a receipt that anyone holding the policy can replay.
- G3. Runs entirely on the user's machines; nothing leaves by default. Levin's network is an
  optional helper for hard questions and receives only the numbered formula.
- G4. Plugs into MCP first, then CI and A2A, without changing the agent or the tools.

## Current state (2026-12-05, github.com/Mattboss10/levin-guard, main)
- Package `levin_guard`: policy format and gate with receipts (`policy.py`), prover
  (`prover.py`), quorum checks (`quorum.py`), MCP proxy over stdio or HTTP with one session per
  agent (`proxy.py`), Ed25519-signed receipts (`signing.py`), command line (`cli.py`: check,
  replay, keygen, proxy). Proof core copied from Levin's engine at 2da403c
  (`levin_guard/core/`, no bittensor dependency).
- Tests: 38 pass (`uv run pytest`), including the proxy as separate processes over stdio and two
  agents over HTTP; CI on GitHub builds the pinned solver and checker and runs them.
- Sample policies: `examples/` (payments, support data, devops IAM; each a v1 with a hole and a
  fixed v2).

## Plan (owner approved 2026-12-05)
- [ ] Weeks 1-2: the proxy against real MCP servers (stdio and HTTP), one session per agent
      session, receipts signed with the company's key. env:any. Exit: Claude Code runs a
      real MCP server through the proxy; a denied call never reaches it.
      Done: stdio and HTTP proxy, sessions by X-Agent-Session header or request _meta, signed
      receipts. Left: run it from Claude Code against a published MCP server (needs the
      owner's machine or the VM).
- [x] Weeks 2-4: GitHub Action that runs `levin-guard check` on policy pull requests and
      posts the calls that break a goal. env:any. Exit: green on a fixed policy, red with the
      calls on a broken one, in this repo's own CI.
      Done 2026-12-05: action.yml + levin_guard/ci.py (job summary and file annotations, no
      write token needed). In this repo's CI the action passed examples/*-v2.json and failed
      examples/payments-v1.json, naming transfer_money(4) -> (5) -> (4).
- [ ] Weeks 3-6: richer policies: text values from fixed lists (email domains, tables), time
      windows, per-target counters; the prover suggests helper goals. env:any.
- [ ] Weeks 6-10: a public attack benchmark (AgentDojo) with every proof and replay published.
      env:vm (long runs).
- [ ] Listing: MCP registry and GitHub Marketplace.

## Open questions for the owner
- Product name: the repository is levin-guard; keep it as the name?

## Decision log
2026-12-05 | owner | build the gate as a second product on Levin's engine, open source | feasibility report and prototype (levin-mcp branch claude/agent-guard-spike)
2026-12-05 | cloud | copy Levin's proof core into levin_guard/core instead of depending on certus | certus pulls in bittensor and the subnet; the copied modules use only the standard library
2026-12-05 | cloud | agent sessions come from the host (X-Agent-Session header or request _meta); unnamed requests share one session | MCP 2026-07-28 is stateless, so a connection no longer identifies an agent; sharing is the stricter default for limits
