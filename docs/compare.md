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
| Per-call policy gateways and proxies | the gateway | through counters, where they keep them (rate limits, spend caps) | some do, one request at a time: Amazon Bedrock AgentCore flags policies that allow everything, deny everything or have no effect | gateway logs |
| Policy languages over a session's history (Dogwood, from AWS) | the gateway | yes: "approval first", counts, totals, order | not the history conditions (see below) | gateway logs |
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

## Checking rules before they go live

Read at the source on 2026-12-25:

- **Cedar and Amazon Bedrock AgentCore.** AgentCore's validation uses automated reasoning to find
  policies that would allow every request, deny every request or have no effect
  ([AWS documentation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-validation-overview.html)).
  Those are questions about one request; the page lists none about a sequence of allowed requests.
- **Dogwood** adds conditions over earlier calls in the session, enforced at run time. AWS writes
  that "temporal conditions do not currently support the powerful automated reasoning analysis
  tools that Cedar provides"
  ([Introducing Dogwood](https://aws.amazon.com/blogs/opensource/introducing-dogwood-runtime-verification-for-ai-agents/)).
- **Tether**, a research system for coding agents, does prove a policy safe for sequences of any
  length, or looks for a sequence that breaks it, in the Lean proof assistant, with a language
  model writing the proof or the sequence
  ([arXiv 2611.25599](https://arxiv.org/abs/2611.25599), section 5.2). So levin-guard is not the
  only work that checks sequences ahead of time. Tether's rules are about files, processes and
  network hosts seen from system calls; levin-guard's are about tool calls, and its answers come
  from a solver, not a language model.
- **NOMOS** turns a written policy into tool-call rules, checks them against the tools' schemas
  with "no prover, solver, or LLM", and replays recorded runs to find rules that block good work
  ([arXiv 2610.11030](https://arxiv.org/abs/2610.11030)).

`bench/cedar/results.md` runs the prover on AWS's own example policies.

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
- The solver builds on Linux and macOS (Windows: WSL). The gate itself is plain Python.
