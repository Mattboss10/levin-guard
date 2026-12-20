# Benchmarks

Two things to run. Both write numbers you can compare with the files in this folder.

## 1. Loophole suite, gate latency, proof scaling (no API key)

```
uv run python -m bench.run --scaling --write bench/results.md
```

Needs the solver (`levin-guard install-solvers`, about 30 seconds on 4 cores) and the MCP extra
(`uv sync --extra dev` does both of the Python parts). Takes about a minute and a half. Leave
`--scaling` out for a 20-second run. Results of the last run: `bench/results.md`.

It measures: whether `check` finds the hole in each example family's policy and proves its fix;
what one tool call costs with the gate in front of a server (median and 95th percentile,
against calling the server directly); and how proof time grows with policy size.

## 2. Claude Code in front of a real MCP server (needs `claude`, logged in)

```
npm install --prefix /tmp/mcp-fs @modelcontextprotocol/server-filesystem@2.4.2
uv run python bench/claude_code_demo.py /tmp/mcp-fs/node_modules/.bin/mcp-server-filesystem
```

Runs `claude -p` with no built-in tools, only the gated server's tools, asks it to read,
summarise, copy a secret and edit a file, then checks the folder and the signed receipts.
Prints a JSON report; exit 0 if every check passed. Results of three runs:
`bench/claude_code_results.md`. A model's behaviour varies between runs; the gate's decisions
for the same calls do not.

The GitHub MCP attack demo has its own page: `demos/github/README.md`.

## 3. AgentDojo through the gate, without a model (no API key)

```
uv run --with agentdojo==0.1.35 python -m bench.agentdojo.run --write bench/agentdojo/results.md
```

AgentDojo (ETH Zurich, NeurIPS 2024) is the public benchmark of prompt-injection attacks on agents
that use tools. This runs every task's ground-truth calls through AgentDojo's own runtime with and
without the gate, and scores both with AgentDojo's own checks; attacks are run as if the agent
obeyed the injection (the worst case). All four suites: banking, slack, travel and workspace (about
20 s). AgentDojo ships no calls for eight workspace attacks; ours are in
`bench/agentdojo/scripted.py`, and each must reach its goal without the gate by AgentDojo's own check.
Policies in `bench/agentdojo/policies/`, results in `bench/agentdojo/results.md`, every gated run's
receipts in `bench/agentdojo/receipts/`. Runs with a model come later and need an API key.
