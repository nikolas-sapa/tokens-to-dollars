# Submission floors — kill criteria that sit above taxonomy

Provenance: migrated from mdpsec/bug-bounty-hunting-prompts, phase-09-triage-gate
(the author's "independent live triage gate"), distilled per
`docs/migration-mdpsec-bbh-prompts.md`. The source called these "researcher
submission floors"; they were its most opinionated field-tested IP.

The always-rejected list kills **classes**. These floors kill **findings that pass
taxonomy but do not survive platform triage** — technically real, honestly
classified, still not worth a submission. A floor is a default, not a law: the
operator's own payout economics may tighten or (deliberately, in writing) loosen
one. Floors sit between the quality gate and the triager-simulation pass.

The floors are the minimum; the manifest may require stricter. Severities below are
**calibrated** severity (see SKILL.md Severity section), never the finder's claim.

## Floor 1 — Pure denial of service (always rejected)

When the highest independently proven impact is availability loss only — lockout,
crash, resource exhaustion, rate-limit bypass with only a denial outcome — reject at
every severity, including Critical. Availability is not what these programs pay for,
and a DoS PoC against production is the fastest way to burn program trust.

- Never execute or intensify a DoS to classify it. Judge from the report and
  read-only controls.
- A bypass that also yields an attacker outcome (auth bypass, value extraction,
  enumeration of a real population) is a different finding — evaluate that outcome
  on its own floor, and record the availability angle as supporting context.

## Floor 2 — SSRF floor: submit only at High+

A technically real SSRF whose proven ceiling is external-only fetch is not a
submission. Blindness is evidence context, not an automatic verdict.

- External-only SSRF is typically P4/P5 taxonomy on Bugcrowd-class platforms; a
  Medium SSRF is rejected under this floor (`ssrf_below_floor`), with the honest
  taxonomy preserved in the draft footer even though the draft is killed.
- What passes: internal network reach demonstrated, metadata endpoints reached,
  response control achieved, or a concrete read-to-write chain. Below that, it is
  a `do-not-submit` with the classification recorded honestly.

## Floor 3 — Session swap is not account takeover

Placing the victim *in the attacker's account* (login CSRF, session-swap, attitude
adjustment) is not ATO. The victim loses nothing they own; the attacker gains
nothing they did not have.

- Passes only when the complete, normal delivery path proves a **Medium+ induced
  consequence**: private data exposure, financial action, persistent
  security-control change, or actual access to a victim-owned record.
- Empty guest carts and attacker-owned profile shells are below floor
  (`session_swap_below_floor`).
- The draft must separate `Attacker delivery` (what a real victim does) from
  `Harness-only actions` (DevTools, CDP, edited storage). Delivery that only works
  in the harness is not delivery. Count every victim step: redirects, back-button
  recovery, confirmations, logins. Contrived sequences and unusual retained state
  reject.

## Floor 4 — Low-sensitivity read-only floor

A scored-Medium taxonomy leaf is not a submission decision. Assess: which fields,
which audience, what population, aggregation/scale, public adjacency, attacker
usefulness. Titles, timestamps, marketing segments, and low-value profile
attributes are below floor (`low_sensitivity_below_floor`) even when the leaf
scores Medium — the honest severity is preserved in the record, the draft is
killed.

**Cutoff for confirmed cross-account reads** — the decision the leaf label cannot
make for you. A read passes this floor only when at least one holds:

1. **Reach at scale** — identifiers are attacker-obtainable in bulk (sequential,
   guessable, listed, enumerable without rate friction), so one read generalizes to
   the population; or
2. **Sensitivity at any scale** — the fields read are credentials, session tokens,
   private messages, financial records, health/legal data, or anything the victim
   treats as secret from other members; or
3. **Reach without a handle** — an attacker obtains a victim's data *without
   already holding its identifier* (search, listing, inference).

A confirmed read of low-sensitivity fields where all three fail — identifiers are
unguessable UUIDs with no disclosed source, fields are low-value, no listing path —
is below floor: `do-not-submit` with the honest severity preserved. When exactly
one of the three is unresolved, that is `needs-evidence`, and the named missing
fact is the test that resolves it.

## Floor 5 — Credential liveness is not credential authority

Liveness proves the value is real; it does not prove impact. Two separate gates:

1. **Liveness** — minimal auth/liveness evidence with a negative control, mapped to
   the repo's closure vocabulary: `confirmed` (live) | `ruled_out` (dead/revoked) |
   `open_proof_gap` (cannot test yet — the named gap is the reopen trigger). A
   secret-shaped string alone is never a
   finding; untested credible in-scope material is a needs-evidence, not a draft.
2. **Authority** — what the live credential actually grants. Public client IDs,
   origin-restricted keys, low-value membership-enumeration tokens, and
   billing-attribution reads do not pass merely because they are live
   (`credential_authority_below_floor`).

Exception: low-entropy redeemable value spaces (gift cards, promo codes) where
unthrottled guessing directly extracts value — show a real hit, or the rate × space
math.

## Floor 6 — Self-only state needs a downstream trust consumer

Bypassing a control with state the attacker can already create on their own account
(KYC/age fields, pending applications, own carts) requires a proven **downstream
trust consumer** and a concrete consequence: consumed entitlement, external
financial loss, completed identity approval, trusted verification shown to others,
cross-tenant effect. No consumer, no finding (`self_only_state_below_floor`).

## Floor 7 — Hardening misses need an outcome

A missing or bypassable brute-force/rate control is a hardening miss until the
brute force reaches an actual outcome: a real credential or OTP guessed, an account
taken, an enumeration oracle run against a real population. Generic "no rate
limiting" is already on the always-rejected list; this floor catches its subtler
cousin.

## The So-What test — applied before every floor

For every draft, answer in one sentence: **what does an attacker actually do with
this?** The answer must be demonstrated impact — data leaked, money moved, account
taken, persistent code executed, admin reached — never the claimed severity, never
the taxonomy leaf's label. "The finder's severity guess is not authoritative; the
So-What evaluation is." A draft that cannot answer the So-What test in demonstrated
terms is `needs-evidence` at best.

## NEEDS-EVIDENCE semantics

`needs-evidence` is reserved for exactly one concrete **researcher-recoverable**
external fact — something a bounded next test on our side can settle. A condition
that requires the vendor or program owner to act is never a valid pass condition:
the submission itself is that question. If the only missing piece needs vendor
cooperation, decide honestly on the floors above (kill or draft as-is), and record
the open question in `severity_change_conditions`.

## Desk-check rule

When no live reproduction has run (all evidence is offline), the review may kill
(`do-not-submit`) or set `needs-evidence` — it may **never** mark a draft
`ready-for-review`. A clean desk check yields `needs-evidence` with the required
next action stated: fresh live reproduction against the current target. Gates fail
closed.

**Interaction with the per-floor pass conditions:** a floor's pass conditions
define what a finding must *prove to become submittable*; the desk-check rule
defines what may *mark it submittable*. So a finding that meets a floor's pass
conditions on paper but has had no live reproduction is still `needs-evidence` —
the floor conditions are necessary, the desk-check rule is the final gate. A cold
review reads "READY" only where a prior live reproduction is on disk.
