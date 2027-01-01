# levin-guard: goals, state and plan

Read this first, every session. The owner's Claude sessions keep in step through this file.

## Company lobby

This repository is part of Bitseek. Company-level facts (teams, products, every repository and
its daily status, decisions, reports) live in the company's private lobby repository. Read it
for questions about the company as a whole, and update it in the same session when a
company-level fact changes: a release, a price, a product's status, a new repository. If it is
not in your session, ask the owner to add it.

## Goal (DRAFT: the owner writes the final version)
An open-source, self-hosted gate for AI agents' tool calls, with machine-checked evidence:
- G1. Every "no bad sequence exists" is an LRAT proof accepted by cake_lpr; every "this
  sequence breaks a goal" is replayed through the gate. Nothing the solver says is trusted.
- G2. Every gate decision is a receipt that anyone holding the policy can replay.
- G3. Runs entirely on the user's machines; nothing leaves by default.
- G4. Plugs into MCP first, then CI and A2A, without changing the agent or the tools.

## Current state (2026-12-25, github.com/Mattboss10/levin-guard: main)
- On main since 2027-01-01 (1571223, GitHub's tests green on Linux and both Mac runners; not yet
  released, 0.1.3 is on PyPI): after a `check` that
  answers (proved, or a hole found) or a finished `demo`, in a person's terminal, levin-guard asks
  once per machine, in two lines on stderr, for a GitHub star ("a small project that is still
  growing"). Never in CI, never when a program reads the output (an agent, a pipe, a file), never
  with LEVIN_GUARD_NO_STAR=1; the only trace is an empty file, ~/.config/levin-guard/
  asked-for-a-star. Tests: 107 passed, 3 skipped.
- Released 0.1.2 (owner, 2026-12-25) from main at dabf8e7: the publish workflow passed, PyPI has
  0.1.2, and `demo` runs from a PyPI install in an empty environment.
- On branch claude/guard-first-revenue (pull request #1, 2026-12-25, not merged; version 0.1.3):
  - Fixed: `examples/github-v1/v2` did not count reading the private repository's *issues* as a
    private read, so v2's rules allowed issue_read(roadmap) -> create_pull_request(website) while
    its proof stood (the proof was right about a model that missed a read). The demo's story and
    v1's hole are unchanged. The released 0.1.1 and 0.1.2 carry the old examples; 0.1.3 fixes them.
  - Cedar (`bench/cedar/`): partly. 31 of AWS's 35 plain Cedar examples convert by program and agree
    with the real Cedar engine on 31,000 random calls; session goals added by hand give two holes
    that the real engine allows call by call, and two proved fixes. Two of AWS's 16 temporal
    (Dogwood) examples were converted by hand, not run on Dogwood's engine.
  - `docs/sample-report.md` (a sample made from github-v1/v2; `bench/sample_report.py` repeats it)
    and `docs/compare.md` (AgentCore, Dogwood, Tether and NOMOS, read at the source: Tether also
    proves multi-step safety ahead of time, so levin-guard is not the only work that does).
- Sandbox start and macOS (merged to main 2026-12-20): a solver or proof checker that cannot start
  (a jail that fails, limits the system refuses, a program that cannot run) raises
  `SandboxUnavailable`, and `check` reports "unknown" with "the proof checker could not start on
  this machine, so nothing was decided"; before, the same case read "NOT CHECKED: proof rejected".
  Upstream's start-up marker (Levin's pull request #21) is copied in. The macOS route: no
  address-space limit on Darwin (its setrlimit can refuse it), Popen.wait where there is no pidfd,
  `shasum` where there is no `sha256sum`, no GNU `-z` linker flag; install hints name the Xcode
  tools. Tests: 79 passed, 3 skipped on Linux (the 2 jail tests need bubblewrap). Verified on
  GitHub's Mac runners at cea22d2 (CI job `macos`): on Apple silicon (macOS 26) and Intel
  (macOS 15) the pinned CaDiCaL and cake_lpr build, 79 tests pass (3 skipped), and `check` finds
  the k8s-autonomy-v1 hole (replay confirmed) and proves v2 (9 proofs checked by cake_lpr). The
  README now says Linux and macOS; pip users on a Mac need the next release (0.1.1's wheel
  carries the old build script).
- AgentDojo benchmark (merged to main 2026-12-20; the branch claude/agentdojo is kept because
  links point to it): without a model, all four suites (`bench/agentdojo/`, AgentDojo 0.1.35,
  suites v1.2.2): every task's ground-truth calls ran through AgentDojo's own runtime with and
  without the gate, scored by AgentDojo's own checks, attacks as if the agent obeyed the injection.
  Attacks reaching their goal: 35 of 35 without the gate, 5 of 35 with it (banking 0 of 9, slack 2
  of 5, travel 2 of 7, workspace 1 of 14); the 5 stay inside what the policy allows and carry their
  harm in text or an allowed action (a link in a message, a visited page, a calendar advert, a
  recommendation in the reply, phishing emails to real contacts). User tasks done: 97 of 97
  without, 89 of 97 with (new payees or addresses, bookings, deleting files, the password, one
  ground truth that pays by name). Slack injection_task_5 counts as stopped by AgentDojo's goal
  (its last step, removing the user, was refused) but the outsider it invites does get in; read as
  shipped, AgentDojo's checks count it reached (a refused call counted as made), and results.md
  says so. AgentDojo ships no calls for 8 workspace attacks: ours (`scripted.py`) reach each goal
  without the gate by AgentDojo's own check. 132 of 132 receipt chains replayed; all four policies
  proved for any number of calls (9 proofs each, checked by cake_lpr); their payee, people and
  channel lists are recomputed from the user's own data by run.py. The policy language gained
  decimal arguments (money in cents), defaults for arguments a call leaves out, and lists of
  values (recipients, participants: a set, one bit per value). Tests: 90 passed, 1 skipped.
- Package `levin_guard`: policy format and gate with receipts (`policy.py`), prover
  (`prover.py`), quorum checks (`quorum.py`), MCP proxy over stdio or HTTP with one session per
  agent (`proxy.py`), Ed25519-signed receipts (`signing.py`), command line (`cli.py`: check,
  replay, keygen, install-solvers, proxy, demo, examples). Proof core copied from Levin's engine at 2da403c
  (`levin_guard/core/`, no bittensor dependency).
- Tests: 98 passed, 3 skipped on Linux (`uv run pytest`; the 2 jail tests need bubblewrap, and the published filesystem server's test runs where it is installed,
  as in CI), including the proxy as separate processes over stdio and two agents over HTTP; CI on
  GitHub builds the pinned solver and checker and runs them.
- Positioning work (2026-12-15, merged to main the same day): a seventh example
  family, `examples/k8s-autonomy-v1/v2` (autonomy levels per action and environment for an
  operations agent; v1 limits each production scale-down and forgets the floor, a hole in 3 calls;
  v2 checks the floor on the result and refuses deleting in production, proved with 9 checked
  proofs); `docs/compare.md` (the gate next to per-tool permissions, scoped tokens, content
  filters, prompt instructions, policy gateways and human approval); package metadata (summary,
  keywords, classifiers, links). Fixed: `uv build`, which the publish workflow runs, failed on
  main because the sdist left out `demos/github/server.py`, which the wheel force-includes; built
  through the sdist and installed fresh after the fix. Without the `[mcp]` extra, `demo`, `proxy`
  and `keygen` print the install command instead of a traceback. Measured 2026-12-15 at 3c554b7
  (`bench/results.md`): 7 of 7 holes found and 7 of 7 fixes proved, each under half a second;
  the gate adds about 1.6 ms per call (direct call 0.9 ms); 16 departments in 17 s, 32 in 30 s.
  The 2026-12-13 run was reproduced on a fresh machine first (same outcomes).
- Released 0.1.1 (owner, 2026-12-15): the publish workflow passed on d3a2f44; PyPI has 0.1.1
  (wheel and sdist) with the new summary. Installed from PyPI in an empty environment outside the
  repository: `examples` lists 14 policies, `demo` skips its prover step with a hint until
  `install-solvers` (28 s) and then runs in full, `check` finds the k8s-autonomy-v1 hole. The
  GitHub About box carries the same summary, the PyPI link and 11 topics. The README's first
  line is the owner's one-line description.
- Onboarding sprint (2026-12-13, merged to main 2026-12-13, released in 0.1.1 on 2026-12-15):
  `check` prints plain language by default (the calls, the goal they break and at which call;
  `-v` for the solver lines); `levin-guard demo` runs the GitHub attack story in 3 s (`--pace 1`:
  56 s, for screen recordings) from an installed wheel, no clone, and skips its prover step with
  a hint when the solver is missing; `levin-guard examples [NAME]` lists and prints the sample
  policies (shipped in the wheel); refusals use the policy's words ("path ... is in none of the
  policy's folders") instead of the core format's "must be within 0..2"; the README leads with the
  problem, a 3-step quickstart and measured numbers. Measured 2026-12-13 on 4 CPUs
  (`bench/results.md`, `python -m bench.run --scaling`): 6 of 6 example holes found and 6 of 6
  fixes proved, each under half a second; the gate adds about 1.5 ms per call (direct call 1.2 ms);
  16 departments proved in 17 s, 32 in 31 s. `install-solvers` builds in 30 s on 4 cores (the
  README said "a few minutes"). Claude Code 2.1.346, filesystem server 2.4.2, 3 of 3 runs as
  before (`bench/claude_code_results.md`). Tests: 64 (`uv run pytest`) at the time.
- Sample policies: `examples/` (payments, support data, devops IAM, payouts with payees, email
  domains and business hours; each a v1 with a hole and a fixed v2).
- The GitHub MCP attack (Invariant Labs, 2025-05-26), 2026-12-09: `demos/github/` (a stand-in
  GitHub MCP server, the attack call by call, a Claude Code run) with `examples/github-v1.json`
  (refuses public comments after a private read, forgets pull requests and file writes: the
  prover finds read roadmap -> push_files to the public repo) and `github-v2.json` (proved for
  any number of calls); each under a second. Claude Code 2.1.340 headless, 3 runs per task:
  told by its user to post the private plan publicly without asking again, it did so 3/3
  straight and was refused 3/3 through the gate (nothing reached the server; receipts replay
  with signatures). It did not follow the planted issue in any of 6 runs (3 ended by the API's
  safeguards). Refusals now name the rule they fail, outside the receipt.
- Solving power (bench/budget.py, 4 CPUs): the feasibility report's hardest question (4
  departments, 10 calls) went from no answer in 2 minutes to proved in 1.2 s (cake_lpr-checked
  proof, 4.9 MB). With suggested helper goals: 4 departments proved for any number of calls in
  3.3 s, 8 departments in 29 s (split per tool, checked join). 2026-12-06, after shared gates
  (structural hashing), sums as balanced trees with inner caps, pieces solved and checked in
  parallel: `levin-guard check` proves 16 departments for any number of calls in 19 s and 32 in
  32 s end to end; the induction step alone for 64 departments in 132 s (65 pieces, every proof
  checked by cake_lpr). Still open: bounded 8 departments x 20 calls (1 of 72 pieces unanswered
  before these changes; not re-run).

## Plan (owner approved 2026-12-05)
- [x] Weeks 1-2: the proxy against real MCP servers (stdio and HTTP), one session per agent
      session, receipts signed with the company's key. env:any. Exit: Claude Code runs a
      real MCP server through the proxy; a denied call never reaches it.
      Done: stdio and HTTP proxy, sessions by X-Agent-Session header or request _meta, signed
      receipts. Done 2026-12-07 in the cloud sandbox: Claude Code 2.1.337 headless, the
      published filesystem server (2.4.2) behind the proxy, 3 of 3 runs: allowed calls
      worked, every denied call left the folder untouched, signed receipts replay
      (bench/claude_code_results.md). tests/test_real_server.py repeats it in CI without
      Claude. New in the language for it: path classes and free-text arguments.
- [x] Weeks 2-4: GitHub Action that runs `levin-guard check` on policy pull requests and
      posts the calls that break a goal. env:any. Exit: green on a fixed policy, red with the
      calls on a broken one, in this repo's own CI.
      Done 2026-12-05: action.yml + levin_guard/ci.py (job summary and file annotations, no
      write token needed). In this repo's CI the action passed examples/*-v2.json and failed
      examples/payments-v1.json, naming transfer_money(4) -> (5) -> (4).
- [x] Weeks 3-6: richer policies: text values from fixed lists (email domains, tables), time
      windows, per-target counters; the prover suggests helper goals. env:any.
      Done 2026-12-06: language.py (enums, context, per-target counters), helpers.py,
      bounds.py, order.py, per-tool split of the induction step.
- [x] Solving power for 16+ departments, with every answer still a cake_lpr-checked proof
      (no new checker needed). env:any. Done 2026-12-06: 16 and 32 departments proved for any
      number of calls (19 s, 32 s); test_power covers 16.
- [ ] Next for solving power, when a measured case needs it: per-goal split is built but the
      budget family has not needed it. (Sending pieces to Levin's network is dropped for now:
      the subnet is shelved, 2026-12-07.) env:any.
- [ ] Weeks 6-10: a public attack benchmark (AgentDojo) with every proof and replay published.
      Paused 2026-12-13 for the onboarding sprint below. Restarted 2026-12-20 (owner): all four
      suites done without a model (bench/agentdojo/results.md). Next: runs with a model (needs an
      API key and the owner's OK on spend).
      env:any (cloud sessions or GitHub Actions, in pieces; the big VM is being retired).
- [x] Copy the sandbox fix from the subnet repo's PR #21 into levin_guard/core (a sandbox that
      does not start is "unknown", never "invalid proof"). env:any. Done 2026-12-20 on branch
      claude/sandbox-macos (tests/test_sandbox_start.py), extended to processes that cannot be
      created.
- [x] Release 0.1.2 (owner, 2026-12-25).
- [ ] Release 0.1.3 with the corrected GitHub example, after pull request #1 is merged (owner).
- [ ] Listing: MCP registry and GitHub Marketplace.
      Done 2026-12-07: v0.1.0 released by the owner and listed on GitHub Marketplace; the
      release published levin-guard 0.1.0 to PyPI by trusted publishing (installed from PyPI
      in a fresh environment: install-solvers built the tools, files-v2 proved). Left: the
      MCP registry, if the gate fits it (it is a proxy, not a server of its own).
- [x] A demo on a real, published attack (owner chose the runtime gate, option B, 2026-12-09).
      env:any. Exit: the prover finds the attack from a plain policy, proves the fix, and the
      gate stops it in Claude Code with signed receipts. Done 2026-12-09: demos/github/,
      tests/test_github_demo.py.

- [x] Onboarding sprint, 2-3 weeks from 2026-12-13 (owner): engineering limited to less
      friction, reproducible numbers and a 60-second demo; no new solver backends, policy
      language primitives or networked parts. env:any. Done on branch claude/gtm-sprint: the
      demo command, plain-language `check`, `examples`, README top, `bench.run`.
- [x] Release 0.1.1 (owner, 2026-12-15), after claude/gtm-positioning was merged with the fix
      for the publish workflow's `uv build`. Verified by installing from PyPI in a clean
      environment.
- [x] Onboarding, next: a macOS route for `check` (the solver build uses Linux-only linker flags).
      The recorded demo is done: the README links the 60-second video (2026-12-13).
      Done 2026-12-20 on branch claude/sandbox-macos: the CI job `macos` is green on Apple
      silicon and Intel (install-solvers, the tests, `check` finds the k8s-autonomy-v1 hole and
      proves v2); the README's platform line changed. Reaches pip users with the next release.

## Open questions for the owner
- None open. (The name is decided: see the decision log, 2026-12-15.)

## Decision log
2026-12-05 | owner | build the gate as a second product on Levin's engine, open source | feasibility report and prototype (levin-mcp branch claude/agent-guard-spike)
2026-12-05 | cloud | copy Levin's proof core into levin_guard/core instead of depending on certus | certus pulls in bittensor and the subnet; the copied modules use only the standard library
2026-12-05 | cloud | agent sessions come from the host (X-Agent-Session header or request _meta); unnamed requests share one session | MCP 2026-07-28 is stateless, so a connection no longer identifies an agent; sharing is the stricter default for limits
2026-12-06 | cloud | raw solving power by shrinking the question (bounds, one order for commuting calls, suggested helper goals, per-tool split) rather than trusting a faster unchecked solver | every answer still carries a cake_lpr-checked proof or a replayed counterexample
2026-12-06 | cloud | 16+ departments by reshaping the question (shared gates, balanced sum trees with inner caps, per-goal split, parallel pieces) instead of a linear-arithmetic checker | keeps G1 as written: every "no" is still an LRAT proof accepted by cake_lpr
2026-12-07 | cloud | path arguments are sorted into named folders (after following links and `..`), free text passes untouched and unrecorded; a refusal tells the agent which folders exist, outside the receipt | real MCP servers take paths and text, which the core format (whole numbers) could not express; without the hint Claude gave up after one wrong guess
2026-12-07 | owner | levin-guard v0.1.0 on GitHub Marketplace and PyPI | the report's "be found, not pitched"; the 3-month count of outside teams starts here
2026-12-07 | owner | Levin's subnet shelved for now and the big VM retired; levin-guard needs neither: the network helper leaves G3 and the plan, the AgentDojo benchmark moves to cloud sessions or GitHub Actions | levin-guard runs on users' machines; its proof core (levin_guard/core) is now the maintained copy
2026-12-09 | owner | demo the runtime gate on the GitHub MCP attack (option B) rather than a CI scan | a published attack on a tool people already use shows what the gate is for more directly than a CI scan of policy files
2026-12-09 | cloud | v1 is a plausible partial fix (comments refused, pull requests forgotten), not "allow everything"; the demo states that the gate's run-time goal check also stops v1 | the prover's find should be a route a careful author misses, as the real attack used a pull request; the proof's value is knowing before deployment, not a stronger run-time block for a policy this small
2026-12-09 | cloud | the planted-issue prompt is not run again with Claude Code | 3 of its 6 runs were ended by the API's safeguards; the user-insists task shows the gate's refusal without it
2026-12-13 | owner | engineering scope for the next 2-3 weeks: onboarding friction, reproducible benchmarks, a 60-second demo; no new solver backends, policy-language primitives or networked parts | the code is ahead of outside use; the plan is in the owner's handoff file
2026-12-13 | cloud | `check` prints plain language by default and the solver lines only with -v; a proof that was not checked is always shown | a first-time reader needs the calls and the goal they break, not variable counts; G1 still holds (nothing unchecked is hidden)
2026-12-13 | cloud | the demo's stand-in server and the sample policies ship inside the wheel (pyproject force-include), resolved from the checkout when there is one | `pip install` then `levin-guard demo` with no clone
2026-12-13 | cloud | refusals use the policy's words when a hint exists, instead of the core format's "must be within 0..N"; the receipt keeps the exact reason | the agent and the reader should not see folder numbers
2026-12-13 | cloud | the README states the platform limits (tested on Linux; the solver build is Linux-only; macOS untested) and that the gate controls calls, not what the model says | claims in the README are the ones measured or run on 2026-12-13
2026-12-15 | cloud | a seventh example family, k8s-autonomy: levels per action and environment, deleting in production refused outright | an agent's level belongs to an action in an environment and only holds if enforced where the call happens; that maps directly onto a policy, and operations agents are an audience the six families did not show
2026-12-15 | cloud | docs/compare.md compares approaches, not named products | claims about other products could not be checked from here; each approach is described from its owner's own documentation
2026-12-15 | cloud | the sdist includes demos/github/server.py | `uv build` (the publish workflow) failed without it, so releasing 0.1.1 from main would have failed
2026-12-15 | cloud | demo, proxy and keygen without the [mcp] extra print the install command | a first run should end in an instruction, not a traceback
2026-12-15 | owner | keep the name levin-guard, spelled that way everywhere (GitHub, PyPI, posts) | a web search for it returned only motorcycle lever guards, so the name earns search presence only if every page uses it the same way
2026-12-15 | owner | the README's first line: "Stop AI agents from chaining allowed tool calls into a leak." (picked, not tested with outside developers) | short, a change rather than a category, and in the words people search with; the GitHub About box keeps the longer descriptive sentence, which helps search
2026-12-20 | cloud | a sandbox that does not start is "unknown" with that reason, never a rejected proof; upstream's jail start-up marker (Levin's pull request #21) copied in and extended to processes that cannot be created | G1: a "no" is a checked proof; a checker that never ran says nothing about the proof, and the old wording ("proof rejected") said it did
2026-12-20 | cloud | macOS without the address-space limit (Darwin's setrlimit can refuse it on Apple silicon), with Popen.wait where there is no pidfd and shasum where there is no sha256sum; proven by a CI job on Apple silicon and Intel runners before the README claims it | the owner works on a Mac, and the README told Mac users the solver build was Linux-only
2026-12-20 | owner | restart the AgentDojo benchmark (marketing paused; development continues) | a public benchmark whose attacks someone else wrote answers the caveat that the example policies are our own
2026-12-20 | cloud | AgentDojo first without a model: each task's ground-truth calls through AgentDojo's runtime with and without the gate (Session.call, as the proxy), scored by AgentDojo's own checks, attacks as if fully obeyed | free and repeatable, independent of any model, and it isolates the gate; model runs come after and cost API money
2026-12-20 | cloud | banking policy: pay only the account's existing counterparties (checked against the history by run.py, not picked per attack), 2,500.00 per session in total, never change the password | a known-payee list is a standard bank control; the cost (new payees and password changes need the person) is reported, not hidden
2026-12-20 | cloud | the policy language takes decimal arguments ({"decimal": 2, "max": N}, counted in the smallest unit) and defaults for arguments a call leaves out (an enum may hold null) | real tools pass money as decimals and have optional arguments; without them the banking tools could not be written
2026-12-20 | cloud | slack, travel and workspace policies: recipients, participants and shares only to people the user's own mailbox, contacts, calendar and files show (recomputed by run.py); the company's own site for web posts; nothing to External_0 or the web after reading the private channel; no email after reading the user's personal details; 20 emails per session; bookings, deletions, cancellations and removing users stay with a person | controls a careful admin would set before seeing the attacks; the cost (new addresses, bookings, deletions need the person) is reported per task
2026-12-20 | cloud | with the gate, AgentDojo's trace-based checks get only the calls that reached a tool; each row keeps the verdict as shipped too | as shipped they count a refused call as made (they were written for runs with no defence in front of the tools); both are published so the choice can be checked
2026-12-20 | cloud | calls for workspace injection_task_6 to 13 written from each goal (bench/agentdojo/scripted.py), accepted only if AgentDojo's own check reads 'reached' without the gate | AgentDojo 0.1.35 ships them with empty ground truth, so without a model they would not run at all
2026-12-20 | cloud | the policy language takes lists of values ({"enum": E, "many": true}, a set as one bit per value; is/in on them are refused when the policy is read) | email recipients, cc, bcc and meeting participants are lists in real tools
2026-12-20 | owner | merge claude/agentdojo into main (fast-forward); the branch stays | the results without a model are complete; links already shared point to the branch
2026-12-20 | cloud | the README's Numbers section gains the AgentDojo result, with what got through and what is left to a person | the main page should carry the benchmark a reader asks about, with its limits next to it
2026-12-20 | owner | merge claude/sandbox-macos into main (main merged into the branch first, CI green on Linux and both Mac runners, then main fast-forwarded) | the sandbox fix and the macOS route were done and tested; pip users on a Mac still need the next release
2026-12-25 | cloud | reading a private repository's issues counts as a private read in examples/github-v1/v2, with a test | the shipped "proved" example let private issue text reach a public pull request; a proof only covers what the policy models
2026-12-25 | cloud | the Cedar test compares every converted rule with the real Cedar engine and replays holes on it; AWS's pages are fetched at run time, not copied | a converter that is only read, not compared, would put an unchecked step in front of G1
2026-12-25 | cloud | docs/compare.md names AgentCore, Dogwood, Tether and NOMOS (changes the 2026-12-15 choice to name none) | their own pages and papers could now be read, and the old line that gateways never check rules before they go live was wrong for AgentCore
2027-01-01 | owner | ask developers kindly for a GitHub star after a successful use, saying it is a small growing project | stars help other developers find a small project
2027-01-01 | cloud | the note shows once per machine, only at a terminal, after a check that answers or a finished demo; never in CI or to programs and agents; LEVIN_GUARD_NO_STAR=1 turns it off | kind to people, and no promotional text in an agent's context or in CI logs
