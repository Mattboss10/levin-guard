# How levin-guard compares

Every approach below answers three questions differently: who decides about a tool call, what
the decision can see, and whether anyone checks the rules themselves before they go live.
levin-guard decides at the call, against goals over the whole session, and checks the rules
before deployment: it returns either a sequence of allowed calls that breaks a goal, or a proof
that none exists, checked by an independent, formally verified checker.

| Approach | Who decides | Sees a sequence of calls? | Checks your rules before they go live? | Record |
|---|---|---|---|---|
| Per-tool permissions in the agent (allow or deny a tool by name) | the agent's client | no | no | client logs |
| Scoped credentials (fine-grained tokens, fewer tools loaded) | the service behind the tool | no | no | the service's audit log |
| Content filters (for example GitHub MCP's Lockdown Mode) | a filter on what comes back | no | no | none |
| Instructions in the prompt, or a model judging each call | a model | sometimes | no | none |
| Per-call policy gateways and proxies | the gateway | through counters, where they keep them (rate limits, spend caps) | no: they enforce the rules as written | gateway logs |
| A person approves every call | a person | by eye | no | approvals |
| levin-guard | the gate, before the call reaches the tool | yes: goals over the whole session | yes: a breaking sequence, or a checked proof | signed receipts anyone holding the policy can replay |

## Why per-call checks miss the attack

In the GitHub attack ([Invariant Labs, 2025-05-26](https://invariantlabs.ai/blog/mcp-github-vulnerability)),
reading the private repository is allowed and opening a pull request is allowed. The leak is the
order: private data read first, a public write after. Simon Willison calls this "the lethal
trifecta": private data, untrusted content and a way out
([2025-06-16](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)). A rule that looks at
one call at a time cannot see it. GitHub's MCP server README calls its Lockdown Mode "a
best-effort content filter" that is "**not** an authorization boundary"
([github/github-mcp-server](https://github.com/github/github-mcp-server)).

## Use them together

levin-guard does not replace the others:

- **Scoped credentials** limit what a mistake can reach. Keep them.
- **Per-tool permissions** remove tools an agent never needs. Claude Code, for example, allows or
  denies MCP tools by name ([permissions](https://code.claude.com/docs/en/permissions)). Keep them.
- **A person approving** fits the few actions where a wrong call at 3am cannot wait until 9am.
  In a levin-guard policy those tools are refused (`examples/k8s-autonomy-v2.json` refuses
  deleting in production), so the agent proposes and a person acts.
- **levin-guard** governs the sequences among the tools that are left: "never write after reading
  `secrets/`", "at most $5,000 a day across all payees", "never scale production below 2". And it
  tells you, before you deploy, whether your rules can be beaten by a sequence of allowed calls.

## What levin-guard does not do

- It controls tool calls, not what the model says. A secret the agent may read can still appear
  in its reply.
- A rule covers what the policy models. Free-text arguments (a message body, file contents) pass
  through unexamined.
- You write the goals. The prover checks them; it does not guess what they should be.
- Proof time grows with policy size: about 17 seconds for a budget with 16 departments, about 30
  for 32 (`bench/results.md`).
- The solver build is Linux-only for now (Windows: WSL). The gate itself is plain Python.
