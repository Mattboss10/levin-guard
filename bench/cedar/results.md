# Can levin-guard check Cedar policies?

**Partly.** The rules convert. The question the prover answers has to be added by a person,
because a Cedar policy does not contain it.

Tested on 2026-12-25 on the example policies AWS publishes for agent tools in Amazon Bedrock
AgentCore (an invented insurance company). AWS's pages are fetched when the test runs, not copied
here. Repeat it with:

```
uv run --with cedarpy==4.12.3 python -m bench.cedar.run
```

## What works

- **The rules convert by program.** 31 of AWS's 35 plain Cedar examples converted, and they agreed
  with the real Cedar engine (version 4.12, through `cedarpy`) on every one of 31,000 random calls.
  As a check on the check, reading `<` as `<=` in the converter was caught.
- **The prover then finds holes that take more than one call.** With AWS's tiered limits, an
  adjuster who may pay up to $1,000 pays twice. With 15 of AWS's policies together, one adjuster
  approves a claim and pays it. The real Cedar engine allows every call in both sequences. With a
  rule about the session added, both are proved closed for any number of calls.

Cedar decides each request alone, so it cannot state the rules that close these two holes. The
goals are ours: AWS's examples do what AWS says they do.

## What a person has to add

Cedar says which calls are allowed. It does not say what a call changes (money paid, a claim
approved) or what must never happen. Those two came from us: 4 to 6 lines per question here, in
`run.py`. For a real company they come from a conversation.

## Temporal policies (Dogwood)

AgentCore's policies are now written in Dogwood, which is Cedar plus conditions on earlier calls.
Two of AWS's 16 temporal examples were converted **by hand**. The conversions agree with all 6 rows
of the decision tables AWS prints beside them. They were **not** run on Dogwood's own engine, so
both findings below are about our reading of the published text.

- **"Require a prior approval for the same claim."** The rule asks for a completed
  `approve_claim` call and does not look at its `approved` value. A call that records
  `approved: false` completes too, and the payment is then allowed. AWS's announcement of Dogwood
  shows a similar rule that does check the value (`output.approved: true`).
- **"Make each approval good for one use."** The rule looks for a payment's *response*. Two
  payments requested before the first one answers are both allowed on one approval. AWS explains
  this risk for spending limits in the same announcement. We did not find this case on the
  examples page, which says to wait for the approval's response before paying.

## What does not convert yet

- Dates, and times of day to the minute (3 examples; levin-guard has whole hours).
- Values inside a nested object argument (1 example).
- Dogwood, by program: it needs a reader for the language, separate request, response and error
  events, and sliding time windows, which levin-guard's format does not have.
- Negative numbers. Cedar allows a payment of -5 under "at most 100000"; levin-guard's numbers
  start at 0, so its gate refuses it. The comparison above uses numbers from 0 up to four times
  the largest limit.
- Open-ended text. The converter reduces it to the values the rules name plus "anything else".
  That is enough to look for holes. Enforcing on real text would need more.

## Size of the work

- **Checking one company's Cedar policies by hand and script:** possible today with this converter.
- **An importer others can run, plain Cedar only:** small to medium. The converter here is about
  260 lines; missing are the items above, reading the tools from an MCP server's own list, and a way
  for a person to write the goals.
- **Dogwood as well:** large. It adds events and time windows to the policy format and the prover.

<!-- measured -->

AWS examples read: 35 plain Cedar, 16 temporal (Dogwood).

| page | example | converts | calls compared | allowed by Cedar | disagreements |
|---|---|---|---|---|---|
| principal | Require an OAuth scope | yes | 1000 | 12 | 0 |
| principal | Permit a specific user | yes | 1000 | 9 | 0 |
| principal | Permit a set of roles | yes | 1000 | 25 | 0 |
| principal | Forbid everyone except a set of roles | yes | 1000 | 973 | 0 |
| principal | Block a user everywhere on the gateway | yes | 1000 | 900 | 0 |
| principal | Permit any IAM caller | yes | 1000 | 40 | 0 |
| principal | Permit one specific IAM role | yes | 1000 | 10 | 0 |
| principal | Match a family of IAM roles | yes | 1000 | 10 | 0 |
| principal | Forbid an account | yes | 1000 | 900 | 0 |
| principal | Forbid a read-only role from write operations | yes | 1000 | 954 | 0 |
| principal | Give each agent its own tool set | yes | 1000 | 22 | 0 |
| principal | Give each agent its own tool set | yes | 1000 | 28 | 0 |
| principal | Match an agent by its workload identity (Preview) | yes | 1000 | 9 | 0 |
| principal | Require an origin identity (Preview) | yes | 1000 | 600 | 0 |
| action-resource | Permit several actions at once | yes | 1000 | 148 | 0 |
| action-resource | Permit a runtime target invocation | yes | 1000 | 93 | 0 |
| action-resource | Permit inference requests on every path | yes | 1000 | 249 | 0 |
| action-resource | Restrict which model may be invoked | yes | 1000 | 53 | 0 |
| action-resource | String equality | yes | 1000 | 71 | 0 |
| action-resource | Set membership | yes | 1000 | 64 | 0 |
| action-resource | Pattern matching | yes | 1000 | 57 | 0 |
| action-resource | Integer comparison | yes | 1000 | 56 | 0 |
| action-resource | Decimal comparison | yes | 1000 | 27 | 0 |
| action-resource | Boolean condition | yes | 1000 | 57 | 0 |
| action-resource | Nested object members | no: argument riskFactors used as text, declared object | | | |
| action-resource | Require an optional parameter | yes | 1000 | 33 | 0 |
| action-resource | Require an optional parameter | yes | 1000 | 948 | 0 |
| action-resource | Stop all tool calls | yes | 1000 | 0 | 0 |
| action-resource | Disable one tool | yes | 1000 | 923 | 0 |
| action-resource | Constrain a job title and its input together | yes | 1000 | 3 | 0 |
| action-resource | Give two roles different limits on one tool | yes | 1000 | 2 | 0 |
| action-resource | Give two roles different limits on one tool | yes | 1000 | 3 | 0 |
| time-based | Example – Open-enrollment window | no: dates and times of day to the minute (context.system.now) | | | |
| time-based | Example – Business hours policy | no: the expression duration | | | |
| time-based | Example – Enrollment window with daily hours | no: dates and times of day to the minute (context.system.now) | | | |

Converted: 31 of 35. Calls compared: 31000
(7279 allowed by Cedar, 23721 denied). Disagreements: 0.

2 AWS policies, caller: an adjuster.
```
split-payments: hole found
  Each of these calls is allowed by the rules, yet together they break a goal:
    1. InsuranceAPI___disburse_payment {"amountCents": 65535}
    2. InsuranceAPI___disburse_payment {"amountCents": 65535}   <- breaks: paid_cents <= 100000
  Replayed through the gate: confirmed.
  The gate's own goal check would refuse call 2, but the rules alone allow it. Fix the rules.
```
The same calls on the real Cedar engine: allowed.

```
split-payments-fixed: proved for any number of calls
  Goal: paid_cents <= 100000
  7 proofs, each checked by cake_lpr, a formally verified checker.
```

15 AWS policies, caller: an adjuster.
```
approve-and-pay: hole found
  Each of these calls is allowed by the rules, yet together they break a goal:
    1. InsuranceAPI___approve_claim {"approved": true}
    2. InsuranceAPI___disburse_payment {"amountCents": 0}   <- breaks: not (approved_one and paid_one)
  Replayed through the gate: confirmed.
  The gate's own goal check would refuse call 2, but the rules alone allow it. Fix the rules.
```
The same calls on the real Cedar engine: allowed.

```
approve-and-pay-fixed: proved for any number of calls
  Goal: not (approved_one and paid_one)
  7 proofs, each checked by cake_lpr, a formally verified checker.
```

Temporal examples, by hand: 6 of 6 rows of AWS's tables agree.

```
temporal-same-claim: hole found
  Each of these calls is allowed by the rules, yet together they break a goal:
    1. approve_claim_no {"claimId": "claim-1"}
    2. disburse_payment {"claimId": "claim-1"}   <- breaks: not paid_without_a_yes
  Replayed through the gate: confirmed.
  The gate's own goal check would refuse call 2, but the rules alone allow it. Fix the rules.
```

```
temporal-same-claim-fixed: proved for any number of calls
  Goal: not paid_without_a_yes
  7 proofs, each checked by cake_lpr, a formally verified checker.
```

```
temporal-one-use: hole found
  Each of these calls is allowed by the rules, yet together they break a goal:
    1. approve_claim {}
    2. disburse_payment_request {}
    3. disburse_payment_request {}   <- breaks: requests <= approvals
  Replayed through the gate: confirmed.
  The gate's own goal check would refuse call 3, but the rules alone allow it. Fix the rules.
```

```
temporal-one-use-fixed: proved for any number of calls
  Goals: requests <= approvals; requests + open <= approvals
  7 proofs, each checked by cake_lpr, a formally verified checker.
```

Cedar on a payment of -5 cents by the adjuster: allowed.

Pages read (sha256):
- principal: `c8b360bfb911d337e3c5656cf6d4f3459cab0a544431dad97998aa66917ebe80`
- action-resource: `608eee43667b6204dc724dc4986383ae9c7e20d33a72e536693dea7e527e63ab`
- time-based: `1283585f1e7cb9f811c145713c2c1b29c26776996cd0894456b91af8072c760e`
- temporal: `5947d9041074e4c5c40c09ef42f6d47b7bd1b273b2ab77a0e9a91d062f481a48`
