# levin-guard benchmark

Measured 2026-12-15 on x86_64, 4 CPUs, Python 3.13.18, levin-guard 0.1.1 at commit 3c554b7. Reproduce: `uv run python -m bench.run --scaling --write bench/results.md`.

## Does `check` find the hole and prove the fix?

7 of 7 policies with a hole: hole found and replayed through the gate. 7 of 7 fixed policies: proved for any number of calls, every proof checked. Median of 5 runs, seconds, whole `check` including the proof checker. The policies were written by the authors with a known hole each, so this shows the prover finds them, not how often real policies have holes.

| policy family | hole | calls to break a goal | seconds | fix | seconds |
|---|---|---|---|---|---|
| devops-iam | hole found | 2 | 0.01 | proved for any number of calls | 0.06 |
| files | hole found | 2 | 0.01 | proved for any number of calls | 0.07 |
| github | hole found | 2 | 0.01 | proved for any number of calls | 0.08 |
| k8s-autonomy | hole found | 3 | 0.02 | proved for any number of calls | 0.12 |
| payments | hole found | 3 | 0.02 | proved for any number of calls | 0.09 |
| payouts | hole found | 3 | 0.03 | proved for any number of calls | 0.27 |
| support-data | hole found | 3 | 0.02 | proved for any number of calls | 0.06 |

## What the gate adds to one tool call

500 sequential calls of a tool that does nothing, over stdio, after 50 warm-up calls. Milliseconds per call. The gate is a separate process between the client and the server, so each call crosses it once each way.

| path | median | 95th percentile | median added |
|---|---|---|---|
| direct, no gate | 0.93 | 1.27 |  |
| through the gate | 2.50 | 2.94 | +1.56 |
| gate, signed receipts | 2.29 | 2.86 | +1.36 |

## How proof time grows with policy size

The budget family (bench/budget.py): N departments, each limited per payment and per day, with a company-wide total that must hold. Whole `check`, every proof checked, seconds.

| departments | result | seconds |
|---|---|---|
| 4 | proved for any number of calls | 0.8 |
| 8 | proved for any number of calls | 4.5 |
| 16 | proved for any number of calls | 16.8 |
| 32 | proved for any number of calls | 30.0 |
