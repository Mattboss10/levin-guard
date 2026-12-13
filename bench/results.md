# levin-guard benchmark

Measured 2026-12-13 on x86_64, 4 CPUs, Python 3.13.18, levin-guard 0.1.0 at commit 1ab3119. Reproduce: `uv run python -m bench.run --scaling --write bench/results.md`.

## Does `check` find the hole and prove the fix?

6 of 6 policies with a hole: hole found and replayed through the gate. 6 of 6 fixed policies: proved for any number of calls, every proof checked. Median of 5 runs, seconds, whole `check` including the proof checker. The policies were written by the authors with a known hole each, so this shows the prover finds them, not how often real policies have holes.

| policy family | hole | calls to break a goal | seconds | fix | seconds |
|---|---|---|---|---|---|
| devops-iam | hole found | 2 | 0.02 | proved for any number of calls | 0.13 |
| files | hole found | 2 | 0.03 | proved for any number of calls | 0.17 |
| github | hole found | 2 | 0.02 | proved for any number of calls | 0.14 |
| payments | hole found | 3 | 0.04 | proved for any number of calls | 0.21 |
| payouts | hole found | 3 | 0.05 | proved for any number of calls | 0.40 |
| support-data | hole found | 3 | 0.04 | proved for any number of calls | 0.15 |

## What the gate adds to one tool call

500 sequential calls of a tool that does nothing, over stdio, after 50 warm-up calls. Milliseconds per call. The gate is a separate process between the client and the server, so each call crosses it once each way.

| path | median | 95th percentile | median added |
|---|---|---|---|
| direct, no gate | 1.18 | 1.82 |  |
| through the gate | 2.64 | 3.55 | +1.46 |
| gate, signed receipts | 2.37 | 2.99 | +1.19 |

## How proof time grows with policy size

The budget family (bench/budget.py): N departments, each limited per payment and per day, with a company-wide total that must hold. Whole `check`, every proof checked, seconds.

| departments | result | seconds |
|---|---|---|
| 4 | proved for any number of calls | 1.0 |
| 8 | proved for any number of calls | 5.2 |
| 16 | proved for any number of calls | 17.4 |
| 32 | proved for any number of calls | 30.9 |
