# Walkthrough — what one AI-assisted hunt actually cost, and what it paid

> **Status: skeleton.** Filled in when the first real end-to-end receipt
> exists — a genuine hunt, real token spend, real dispositions, real
> outcome (including if the outcome is zero). Placeholders look like
> `[R:…]`. Nothing ships with placeholders in it. Target audience: a
> practitioner deciding whether to bother. Length target: a 7-minute read.

## The question

Every agentic security demo ends the same way: a finding, maybe a
impressive chain, no numbers. What it cost to get there, what got
rejected along the way, and whether anything ever paid — absent. This is
the same hunt told the other way: ledger first.

## Setup (60 seconds)

- `[R:harness + model used, exact versions]`
- `[R:program picked and why — payout ceiling, safe harbor, scope fit; one sentence]`
- Clone, `python3 tools/ledger/ledger.py --ledger examples/sample-ledger.md`
  so the reader knows what a receipt looks like before the real one.

## The hunt as it happened

Chronological, honest, unedited except for redaction. Each entry: intent,
cost, outcome.

| # | intent | cost | outcome |
|---|---|---|---|
| `[R:int-…]` | `[R:…]` | `[R:$…]` | `[R:finding/FP/blocked/fact]` |

Include the boring rows. Especially include the boring rows — the FP that
looked good for an hour, the surface that was hardened and deserved its
honest-zero.

## The dispositions

The drafts the pipeline produced, verbatim verdict lines:

```
[R:2-4 real checklist lines incl. at least one needs-evidence or do-not-submit]
```

Why the kill was correct, in one sentence each. This is the trust
section: the pipeline rejecting its own work is the feature.

## The receipt

Full ledger output for the engagement, verbatim:

```
[R:ledger output — spend per model, yield per technique, cost per finding, pipeline, payout/spend]
```

Then the arithmetic in prose: `[R:X]` intents, `[R:$Y]` spend,
`[R:Z]` findings of which `[R:n]` killed before submit, `[R:$P]` paid
(or: zero — say it plainly if so).

## What the numbers mean and don't mean

- One engagement is a sample of one. Power-law payouts mean most hunts
  lose money; this one `[R:did/didn't]`.
- Costs are `[R:billed/estimated]` — say which, and what that means for
  the ratio.
- What would have been different without the pipeline: `[R:honest counterfactual — time, FP cost, dead submissions avoided]`.

## Reproduce it

Exact commands, exact versions, pinned commit. The reader should be able
to rerun the ledger math against the published artifact even though the
hunt itself is not rerunnable.

## Methodology footnotes

- Redaction: what was removed and why (target identity if program
  requires, secrets, third-party PII).
- Dedupe verdicts: citations.
- Zero-inflation pledge: every number in this post comes from the ledger
  file, which ships (redacted) with the post.
