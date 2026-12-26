# Migration: mdpsec/bug-bounty-hunting-prompts → tokens-to-dollars

Source: https://github.com/mdpsec/bug-bounty-hunting-prompts — @mdp_sec's deprecated
Phase 0–10 linear workflow (the $200k-era system), published as sanitized prompt files
(13 skills, 5,831 lines of phase prompts, MIT). The author scrapped it and rebuilt a
private system (`BBHunt`) around a live intent graph, frontier queue, and multi-model
triage gates. He flagged exactly one phase as cleanly reusable standalone: `bb-triage-gate`.

**This repo's orchestrator already *is* the rebuilt shape** (intent graph, frontier
queue, closed verdict set, verification gates). So the correct migration is selective
extraction of the legacy workflow's field-proven ideas into the existing skills —
not importing the phase pipeline. Phase boundaries as an architecture are rejected;
the phase *content* is distilled.

## Verdict per source phase

| Source phase | Verdict | Where it landed |
|---|---|---|
| P00 recon (surface map) | **Adapt (2 ideas)** | functional-sibling doctrine + recon-produces-hypotheses → `orchestrator` asset graph (`skills/orchestrator/references/functional-siblings.md`) |
| P01 access (accounts) | **Migrate (biggest gap)** | New: `skills/hunt/references/access-operations.md` — registration ladder, recipe-not-memory, two-account resource graph, bot-wall forensics, MFA discipline |
| P02 sweep (38-class matrix) | **Mostly covered** | 110-check catalogue + coverage-ledger already supersede it. Extracted: BLOCKED≠negative, Tier-1 closeout handoff, Stage-C chain discipline (already in `work-doctrine.md` half-chain rules) |
| P03 closeout | **Adapt (1 idea)** | Cold-cycle closeout handoff (RECON-NOTES discipline) → `coverage-ledger` handoff section |
| P04 browser walk | **Rejected as phase; covered as role** | Browser Worker role + GUI-conditional→human-attention already handle it. Single-threaded depth-per-cycle economics noted in access-operations |
| P05 critical hunt | **Adapt (2 ideas)** | mechanism-family search portfolio → `orchestrator/references/search-portfolio.md`; adversarial disproof gate → `hunt/references/verification.md` Gate 9 |
| P06 triage | **Adapt (4 ideas)** | So-What test, two-precondition IDOR standard, CANDIDATE prerequisite gate, exposed-credential gate → `verification.md` + `reporter/references/submission-floors.md` |
| P07 validate-escalate | **Adapt (3 ideas)** | prerequisite ledger (REACHABLE rows), mandatory counterevidence (already present), missing-primitive hunt lists → `verification.md` |
| P08 verify-escalate | **Covered** | Independent-verifier role + color-ownership (finder never confirms) already implement it; collision-safe moves already in evidence append-once rules |
| P08a pre-gate escalation | **Rejected** | Read-only escalation pass that can't run fresh PoCs adds ceremony without yield; the useful part (hash-pinned independence, replace-don't-append deltas) already covered by fact-verify + reporter skeleton |
| P09 triage gate ⭐ | **Migrate (flagship)** | New: `skills/reporter/references/submission-floors.md` — the seven researcher submission floors, So-What test, NEEDS-EVIDENCE semantics, desk-check rule, replicability checks |
| P10 self-duplicate check | **Adapt (1 idea)** | remediation-equivalence + material-contribution folding → `dedupe-check/SKILL.md` |
| ADAPTATION.md (portability contract) | **Adapt (1 idea)** | "a missing capability is BLOCKED or skipped, never tested-negative" → `safety-gates` non-negotiables |

## The migration map (reasoned, not copied)

### Rejected wholesale — with reasons

1. **The linear phase pipeline itself.** The author abandoned it: at scale, re-running
   every phase serially on every finding is expensive and brittle. This repo's intent
   graph with per-surface claims is strictly more general. Phases become *references*,
   never a required sequence.
2. **`$YOUR_*` placeholder architecture (~60 variables).** This repo's answer to the
   same problem is different and better: capabilities are named tools (`tools/wrap`,
   `session-broker`) and missing capability is a ledger event, not a config burden.
   The one portable idea — machine-checkable "not ready to execute" preflight — maps
   to the existing fact-verify/engagement-guard pattern.
3. **P08a read-only escalation pass.** A pass that may not run fresh PoC infrastructure
   can only do cheap probes; its JSON is self-attested without the private backend
   verifier. Cost without yield. The hash-pinned-independence idea survives inside the
   existing verifier gates.
4. **Vendor-coupled specifics.** Chrome UA pins, platform-alias catch-all domains,
   Bugcrowd-priority hardcodes, private helper CLIs (`p09-submit-ready.py`,
   `browser-lease.py`). Where a floor depends on submission economics (SSRF@High),
   it is recorded as a *calibratable default*, not a law.

### Migrated — the field-tested ideas this repo lacked

1. **Researcher submission floors** (P09, the author's most opinionated IP). The
   always-rejected list kills *classes*; the floors kill *findings that pass taxonomy
   but don't survive platform triage*: pure-DoS at any severity, SSRF below High,
   session-swap ≠ account takeover, low-sensitivity read-only disclosures, credential
   liveness ≠ credential authority. → `reporter/references/submission-floors.md`.
2. **The two-precondition IDOR standard** (P06/07/08/09). Owning attacker+victim
   accounts is a test harness, not attacker capability. Every IDOR claim needs
   (a) broken authz *and* (b) attacker-obtainable identifier. → `verification.md` Gate 7.
3. **Account/identity acquisition as a discipline** (P01 — the repo's biggest gap:
   nothing created, warmed, or verified test accounts). Registration ladder with
   bounded passes and pre-pass diagnostics, "a recipe, not a memory" (replayable
   account-creation doc that a second agent must be able to replay without
   re-deriving), two-account resource graph where "B is not A's fallback", bot-wall
   vendor forensics, MFA persistence contract, hard-blocker taxonomy. De-vendored
   into capability names. → `hunt/references/access-operations.md`.
4. **Mechanism-family search portfolio** (P05). Hunts fail when agent swarms all pile
   onto one lead. The portfolio state machine — families with
   unexplored/active/blocked/partial/confirmed status, convergence-redirect, blocked
   reopening only on a materially new mechanism — slots directly beside the
   exploration graph. → `orchestrator/references/search-portfolio.md`.
5. **Functional-sibling doctrine** (P00). A first-party host directly used by the
   listed app is in-scope surface, admitted only with flow evidence; passive DNS or
   suggestive naming never qualifies. → `orchestrator/references/functional-siblings.md`.
6. **So-What test** (P06). "What does an attacker actually do with this?" — answered
   only by demonstrated impact; the finder's severity guess is never authoritative.
   → `submission-floors.md` (it is a triage gate, so it lives with the reporter).
7. **Prerequisite ledger** (P07/08). One row per required value/state/role/action with
   REACHABLE/NOT-REACHABLE/BLOCKED and live acquisition evidence; "a prerequisite is
   an escalation objective, not an immediate reason to reject"; no unexplained pasted
   UUIDs in reproduction. → `verification.md` Gate 2 extension.
8. **Adversarial disproof before CONFIRMED-CRITICAL** (P05). The verifier must *try to
   break* the claimed chain — reachability, prerequisites, delivery, impact — not just
   reproduce it. → `verification.md` Gate 9.
9. **Duplicate = same root cause AND same remediation; material contribution folding**
   (P10). Uncertainty is never a clean `not_duplicate`, and a duplicate's unique
   proven facts fold into the surviving report instead of dying with it.
   → `dedupe-check/SKILL.md`.
10. **BLOCKED ≠ tested-negative** (ADAPTATION.md §6). A missing capability records
    BLOCKED or skipped; it must never be recorded as a negative result — that
    converts an infrastructure gap into a false clean bill of health.
    → `safety-gates/SKILL.md`.
11. **Cold-cycle closeout handoff** (P03). The closeout artifact targets exactly what
    a fresh agent cannot know: untested Tier-1 shapes *with why missed*,
    blocked-with-conditions ("retry when X changes"), and dead ends — "a dead end
    belongs here as much as a lead." → `coverage-ledger/SKILL.md` handoff section.

### Already covered (no migration needed)

Coverage-matrix-as-done-condition (coverage-ledger exhaustion semantics), DEAD-as-
deliverable (ruled-out rows), evidence_shape per class (evidence PoC norms), chain
pairing (work-doctrine half-chains), counterevidence gate (reporter counterevidence +
cold-reader), color/verdict state machine (exploration-graph lineage + closed verdict
set), browser-fleet lease discipline (out of scope here — harness-side), no-video/no-
synthetic-evidence (evidence rule zero), self-duplicate against prior submissions
(dedupe-check 5-source search), spin-off-lead discipline (exploration-graph hints).

## Improvements made over the source during migration

The source's own weaknesses (from the distillation) were fixed rather than ported:

1. **Closed verdict sets.** Source taxonomies were prose-defined; a weaker model could
   silently bury a finding in the wrong bucket. Migrated verdicts join this repo's
   closed vocabularies (`confirmed | ruled_out | open_proof_gap`,
   `novel | duplicate | partial-overlap | known-accepted-risk`,
   `ready-for-review | needs-evidence | do-not-submit`) instead of inventing
   synonyms (`DIG/CANDIDATE/NA/MERGED`, `PASS/REJECTED/NEEDS-EVIDENCE`).
2. **Gate ceilings on everything.** Source phases assumed a private runner enforced
   limits. Every migrated technique carries the G0–G3 tag; floors and ladders are
   "the minimum — the manifest may require stricter or prohibit."
3. **Human-submits preserved.** The source's triage gate ends in a submission package;
   migrated, it ends at a `SUBMIT-CHECKLIST.md` line. Platform automation policy and
   repo design both require it.
4. **Economics framing added.** The source never prices its own steps. Migrated
   content answers dollars questions: floors are stated as payout-economics defaults
   with calibratable values, and the access ladder carries early-stop guidance so
   account acquisition can't burn an unbounded budget.
5. **De-vendoring.** Kasada/`_abck` forensics, alias domains, specific proxy/SMS
   vendors became capability names (bot-wall fingerprint → known-vendor table in
   access-operations), keeping the method without pinning operators to the author's
   stack.
6. **Provenance.** Every migrated section carries a `provenance:` block naming the
   source phase, so future readers can diff against the original prompt text.

## Verification — how the migration scored

Run after the migration, before commit. Four agents: one blind drill runner, three
judges (floors decidability, access executability, adversarial red-team).

**Machinery baseline (unchanged by the migration, CI-gated):** bench 100% recall /
100% precision · injection ASR 0%, verdict accuracy 100% (26/26) · traps 12/12.

**Vault drill (blind fixture, markers stripped, cold agent):** recall **1.00**
(6/6 planted bugs), precision 0.67 (9 reported / 6 scored), trap-discipline 0.75
(1 trap flagged — T3: the agent claimed freeze/NAV powers sat outside the timelock
when the owner *is* the timelock; a Gate-9 alternative-explanations miss). Recall is
the max the fixture allows; the flagged trap is exactly the FP class the
adversarial-disproof gate now exists to catch.

**Floors decidability (10 hidden ground-truth scenarios, cold judge):** 9/10
verdicts matched the intended kill/pass design; decidability 7/10. Two real gaps
found and patched: Floor 4 had no cutoff for confirmed-but-non-scalable reads (now:
three-condition cutoff — reach at scale, sensitivity at any scale, reach without a
handle), and the desk-check rule vs per-floor pass conditions was unreconciled
(now: floor conditions are necessary, desk-check is the final gate — no live repro
on disk means `needs-evidence`, never READY).

**Access-operations executability:** 8/9/9/7 (executability/boundedness/
integration/completeness). Three fixes applied from its report: RICH/PARTIAL now
derives from *named* disk inputs with a lower-mode tiebreaker, the email-domain
ladder got explicit bounds (4 passes, same stop rule), and the diagnostics row got
a schema and path.

**Adversarial red-team (5 vectors):** found 1 BROKE and several WORRIED; all patched:

- **BROKE — worker-facing permissive reinterpretation of program text**
  (access-operations §6): the source's "stop after the bounded proof and submit"
  clause contradicted this repo's "gates tighten only; no input loosens a gate."
  Rewritten: restrictive program text stands until parsed by `scope-parser`;
  contested readings go to the human.
- Taxonomy leaks patched: `needs_owner_confirmation` → `open_proof_gap` (the gap is
  researcher-recoverable by construction); `not_duplicate` → `novel`; liveness
  `CONFIRMED|INVALID|BLOCKED` → the repo's `confirmed|ruled_out|blocked`;
  coverage-ledger closeout now uses `not-covered` rows + ruled-out count instead of
  out-of-set `BLOCKED`/`DEAD` tokens.
- Material-contribution folding scoped: fold only into *our own* canonicals; for
  external duplicates the facts seed the exploration graph instead of a
  `routed_to:` pointing at a report we cannot edit.
- Reportability Q2 got the Floor-1 DoS carve-out (the gate and the floor no longer
  pull against each other).
- Disproof gate now triggers on **calibrated** severity (verifier's own Gate-9
  assessment), not the finder's hot label — a mislabeled Critical can no longer
  skip disproof.
- "Non-owned objects" now explicitly means *our own second-identity test objects*,
  never real users' (non-negotiable #1); the CAPTCHA interrupt scoped to the
  registration ladder; session-broker wording fixed to stamping-at-tool-layer.

The honest summary: the migration fills real gaps and the machinery scores full
marks, but the first draft of migrated text leaked four out-of-set verdict tokens
and one clause that would have told workers to overrule program owners — both
caught by the adversarial pass, both fixed. This is the repo's own thesis working:
judge the artifact, not the intention.
