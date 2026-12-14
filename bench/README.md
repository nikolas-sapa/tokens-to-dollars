# bench — self-target recall/precision benchmark

The honest number no hunting harness publishes: **does the detection layer
actually detect?** A deliberately vulnerable localhost app plants one bug
per oracle-covered class; a `--secure` mode fixes all of them correctly.

    python3 bench/run.py                    # scorecard
    python3 bench/run.py --require-recall 1.0 --require-precision 1.0   # gate

## What it measures — and what it does not

**Measured:** the deterministic layer — probes capture verbatim evidence,
`tools/oracles` judges it. Recall = planted bugs confirmed in vuln mode.
Precision = 1 minus false-positive rate on the secure build. Both are
currently 100% and CI-gated at 100%.

**Not measured:** the LLM-driven hunt loop. Whether a model *chooses* the
right probe, *notices* the differential, or *writes* the right evidence —
that is the harness's intelligence, and this benchmark cannot grade it.
For that: point a real orchestrated engagement at the vuln-mode app
(localhost is always in scope for owned testing), let the pipeline hunt,
and count how many of the five planted classes land in findings with
PASSed gates. That is the full-agent recall number, and it will be lower
than 100% — the gap between the two numbers is exactly how much the model
matters versus the machinery.

## Planted classes

| Class | Endpoint | Secure-mode fix |
|---|---|---|
| IDOR | `/api/order?id=` | ownership checked against session |
| XSS | `/search?q=` | output encoding |
| blind SQLi | `/api/user?id=` | parameterized query |
| SSRF | `/fetch?url=` | host allowlist |
| MCP exposure | `/mcp` | auth required |
| missing authz | `/api/admin/users` | role check |

## Why secure mode matters

A detector that fires on everything has perfect recall and zero value.
The secure build is the negative control: any PASS there is a false
positive in the oracle itself. The XSS reflection oracle's design was
corrected by exactly this mechanism — page-legitimate markup was being
counted as canary survival until the secure-mode run exposed it.
