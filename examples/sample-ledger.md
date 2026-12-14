# Sample ledger — synthetic demo data, not a real engagement

Illustrative rows so you can run the scoreboard with zero setup:

```
python3 tools/ledger/ledger.py --ledger examples/sample-ledger.md
```

Note what it shows honestly: one finding that turned out duplicate (no
payout), one false positive, one blocked intent, and one finding still in
the pipeline. Most hunts burn tokens — the ledger exists to measure that,
not to hide it.

| date | program | intent-id | worker | model | in-tokens | out-tokens | est-$ | outcome | finding-id |
|------|---------|-----------|--------|-------|-----------|------------|-------|---------|------------|
| 2026-01-05 | demo-shop | int-0001 | hunt-idor | opus | 182000 | 11900 | 3.62e | finding | F-0001 |
| 2026-01-05 | demo-shop | int-0002 | hunt-xss | sonnet | 96000 | 8200 | 1.41e | FP | |
| 2026-01-06 | demo-shop | int-0003 | hunt-ssrf | sonnet | 104000 | 9100 | 1.58e | blocked | |
| 2026-01-07 | demo-bank | int-0004 | hunt-idor | opus | 210000 | 14300 | 4.22e | fact | |
| 2026-01-08 | demo-bank | int-0005 | hunt-graphql | opus | 198000 | 13200 | 3.98e | finding | F-0002 |

| date | program | finding-id | status | amount |
|------|---------|------------|--------|--------|
| 2026-01-10 | demo-shop | F-0001 | duplicate | 0 |
| 2026-01-12 | demo-bank | F-0002 | submitted | |
