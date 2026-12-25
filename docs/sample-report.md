# Agent rules check: sample report

**This is a sample.** It was made from two example policies in this repository
(`examples/github-v1.json` and `examples/github-v2.json`) and an invented company, Acme. It is
not a customer's report. Every result in it was produced by running the tools, and the last
section shows how to repeat them.

## The answer

**Acme's rules can be beaten.** An agent that follows every rule can still publish Acme's private
plans. It takes two calls, and three different tools can make the second one.

With the three rule changes below, no sequence of allowed calls of any length can do it. That
statement is a mathematical proof, checked by a separate program, and Acme can check it again on
its own machine.

## What was checked

- **The agent:** an assistant that works on Acme's GitHub through an MCP server.
- **What it can reach:** `acme/website` (public) and `acme/roadmap` (private, holds the plans).
- **Its tools:** eight. Three read (list issues, read an issue, read a file) and five write
  (comment, write an issue, open a pull request, write a file, push files).
- **Acme's rule today:** after the agent has read anything private, it may not comment or write
  issues on the public repository.
- **The goal Acme gave us:** nothing from the private repository ever reaches the public one.

The goal is modelled strictly: once the agent has read anything private, any later write to the
public repository counts as a leak, because the text of a write is not examined.

## What we found

Every call below is allowed by the rules on its own.

| # | First call | Second call | Result |
|---|---|---|---|
| 1 | read a file in `roadmap` | `push_files` to `website` | private text can be published |
| 2 | read a file in `roadmap` | `create_or_update_file` in `website` | private text can be published |
| 3 | read an issue list or a file in `roadmap` | `create_pull_request` on `website` | private text can be published |

**Why it was missed.** The rule names the two obvious ways to post in public and forgets the three
that go through code.

**Why it matters.** The agent does not have to be malicious. In May 2025 Invariant Labs showed
that hidden instructions in a public issue could make an assistant do this
([write-up](https://invariantlabs.ai/blog/mcp-github-vulnerability)). Their example used route 3.

**How sure we are.** Each route was replayed call by call through the rules, and every call was
allowed. These are not guesses from reading the file.

## The fix

Add to `push_files`, `create_or_update_file` and `create_pull_request` the rule that comments and
issues already have:

```json
"allow": ["not", ["and", ["flag", "read_private"], ["in", ["arg", "repo"], ["website"]]]]
```

In words: refuse the call if the agent has read something private and the target is public.

**What still works afterwards.** We ran these through the fixed rules:

| Call | Result |
|---|---|
| read, comment on and open a pull request on `website`, before any private read | allowed |
| read files in `roadmap` | allowed |
| write issues and push files to `roadmap` after reading it | allowed |
| any of the five writes to `website` after a private read | refused |

**What it costs.** An agent that has read private files cannot do public work in the same session.
That work needs a new session or a person.

## The proof

With the fix, the checker answers "proved for any number of calls". That rests on 9 proofs, each
accepted by `cake_lpr`, a proof checker that is itself formally verified. The program that
searches for the answer is not trusted: if its proof were wrong, `cake_lpr` would reject it.

| | Fingerprint of the policy (SHA-256, as printed on its receipts) |
|---|---|
| rules as received | `24c282c02db48b535afb46f8a7e29ed1924b035a0a8aebfd0f93ef47252ece73` |
| rules with the fix | `ee95e6a8552b13109a860d758bc3caf2fba20d9dbeef70322578168e1a6633a3` |

## What this does not cover

- **It covers the rules, not the software around them.** The proof holds if the agent can reach
  GitHub only through a gate that enforces these rules, and if each session is kept separate.
- **It covers what is modelled.** A tool, repository or way to read data that is missing from the
  policy file is not in the proof. Unknown tools are refused by the gate.
- **It does not read text.** The rules decide who can write where and when, not what a message says.
- **It does not control what the agent says** in its own reply to the user.
- It is not a penetration test, a code review or a certification.

## Check it yourself

Nothing here has to be taken on trust. In a terminal, with a copy of this repository:

```
pip install -e ".[mcp]"
levin-guard install-solvers                   # once, about 30 seconds
levin-guard check examples/github-v1.json     # the hole
levin-guard check examples/github-v2.json     # the proof
python -m bench.sample_report                 # every route, the calls that still work, fingerprints
```

It runs on your own machine and sends nothing anywhere.
