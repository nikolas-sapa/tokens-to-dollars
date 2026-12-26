# Access operations — test-identity acquisition and the two-account standard

Provenance: migrated from mdpsec/bug-bounty-hunting-prompts, phase-01-access (1,153
lines, the heaviest phase in that workflow), distilled per
`docs/migration-mdpsec-bbh-prompts.md`. Hunt Stage 2 says "create accounts A and B";
this reference is how. Everything here is G2: researcher-owned accounts only, within
the manifest, human approval for anything state-changing beyond self-registration.

The gap this fills: the session-broker *holds* credentials and safety-gates *consume*
test accounts, but nothing in this repo created, verified, or disciplined them. This
is the method, de-vendored to capability names — operators pick their own providers
and record them in `memory/` (never in tracked files).

## 0. The access-mode contract

Derive the access mode **mechanically from disk after every access attempt** — never
ask, never default, never negotiate it mid-hunt:

- **Inputs (the only ones):** `raw/auth-a.json` + `raw/auth-b.json` (authenticated
  sessions exist and are live), the merged endpoint files' auth-only endpoint count
  (`raw/recon-endpoints-auth-only.txt` line count), and whether a traffic-capture
  artifact exists for the authenticated walk. If a named input file is absent, the
  factor counts as failing — absence is data, not a judgment call.
- `RICH` — both auth files live AND auth-only endpoint count ≥ 20 (source default;
  calibrate per program size) AND capture artifact exists.
- `PARTIAL` — authenticated access but thin coverage or capture gaps.
- `UNAUTH` — no authenticated access. **UNAUTH is not failure** — the source hunter
  reports criticals from programs where no account was ever created. Record it,
  route public-surface priority, move on.
- **Tiebreaker:** when the count threshold is arguable (small app under 20, large
  one at 15), take the **lower** mode and record why; a human may upgrade the mode
  in writing in the target profile. Never upgrade it yourself.

The mode routes the sweep's priorities and is recorded in the target profile. Downstream
intents inherit it; they never re-derive it.

## 1. Registration ladder — bounded passes, diagnostics before action

Work the ladder one pass at a time; record a diagnostics row **before** each pass
(observed failure mode of the previous pass, not a guess). Diagnostics rows append
to `memory/targets/<program>/access-diagnostics.md`, one line per pass:
`<UTC> | pass <n> | condition | observed failure | next condition` — replayable
schema, no prose. A pass = one attempt under
one useful condition on a fresh identity:

1. Expected geo, fresh identity
2. Fresh IP, same geo
3. Alternate geo
4. Alternate provider, same-country sticky
5. Most promising remaining condition, fresh exit IP

- **Hard blockers stop the ladder, not the engagement:** mandatory KYC, mandatory
  paid plan, invite-only, SSO-only, national-ID verification, no reachable
  verification channel after the documented ladder. Record as `BLOCKED` with the
  exact missing capability — a hard blocker is data for program selection, not a
  puzzle to defeat.
- **CAPTCHA/anti-bot intervention is the only sanctioned interrupt *inside the
  registration ladder*.** An unresolved interactive challenge on a held session
  goes to `human-attention` (the human-routing flag defined in
  `skills/orchestrator/SKILL.md` — GUI-conditional candidates route there,
  never to worker dispatch); the answer is `done` or `skip`; the access mode is
  still recomputed from disk. The repo's other human gates (circuit-breaker unpark,
  blocking questions, gate overrides) are unaffected.
- Social-identity registration only where the target visibly offers it.
- Email-domain laddering (e.g. catch-all domains, platform aliases) is a separate
  bounded ladder — never mixed into the provider ladder. Same discipline: at most
  four domain passes, diagnostics row before each, `BLOCKED` after the last.
- **Early-stop economics:** the ladder is bounded (default: the five passes above).
  If five passes fail with diagnostics recorded, record `BLOCKED` and stop. Account
  acquisition must never become an unbounded budget sink — log spend to the ledger.

## 2. A recipe, not a memory

Every successful registration produces `memory/targets/<program>/account-recipe.md`
— operational enough that **a second agent replays it without re-deriving anything**:

- page sequence with field-level notes;
- challenge handling actually encountered (vendor, version, where it hooks);
- verification flow (polling, token shape, latency observed);
- MFA enrollment steps and recovery-code state;
- a **"What did NOT work" table** — and the replaying agent is forbidden from
  repeating those rows.

A recipe the second agent cannot follow is a failed recipe: rewrite it before
provisioning account B.

## 3. The two-account resource graph — B is not A's fallback

Before any authz testing, build the resource graph: for each object category the app
exposes (tenant/account, primary business object, workflow instance, upload,
invitation/member, subscription/entitlement, status transition), record
`usable | gap | not-exposed` **with evidence**, for **both** accounts.

- **B is not A's fallback.** Account B is a second full identity, not a spare —
  provisioned by replaying the recipe, holding **its own equivalents of every
  cross-tenant object type**. Every cross-tenant test downstream depends on this:
  a missing B-side object silently converts IDOR coverage to PARTIAL.
- Provisioning uses the free tier; never payment or KYC paths.
- "Registration succeeded but the app is an empty shell" (one create-first-object
  CTA, no other nav) is a signal to **provision objects**, not to conclude the
  surface is thin.
- An object usable by A but not B is recorded as a gap — gaps are findings about
  our own setup, and every gap must be either closed or explicitly carried as a
  coverage limitation.

## 4. Bot-wall and challenge forensics

When registration or authenticated use hits an anti-bot wall, classify it before
choosing a response — the class determines whether capture/automation continues or
backs off entirely:

- **Client-side challenge tokens** (ticket-issuing JS SDKs): the token often rides
  only on certain request classes; identify which. If the sensor validates against
  transport fingerprints, a MITM proxy breaks the flow — capture off, not capture
  harder.
- **Edge sensor cookies** set by server-driven JS: if capture breaks the sensor,
  the wall is the capture method, not the target.
- **Challenge classification:** a solver-recognized request with an empty token =
  acted but rejected; a custom iframe host = extension-injection gap; version
  differences of common challenge frameworks behave differently — identify the
  version, don't pattern-match the family.
- **HTTP semantics:** a 422 during registration is a challenge failure, never
  relabel it as an email-domain rejection or a policy block.
- Record every classification in the account recipe. These notes are per-target and
  save the next engagement the same diagnosis.

## 5. MFA and verification persistence

- Distinct factors and seeds per account; capture the `otpauth://` secret **before**
  enrollment completes; decode QR codes locally, never through an online service;
  generate codes locally.
- Track recovery codes per-code with consumed markers.
- Device-bound or session-only factors that cannot be reused get an honest
  `MFA session-only` record — the recipe says so, and re-authentication steps are
  part of the recipe, not an improvisation.
- Platform-supplied credentials (bug-bounty programs that hand out test accounts)
  are driven via the target's own recovery/magic-link flows when direct login is
  unavailable; search semantics of the supplied inbox (active vs archive store) are
  recorded in the recipe; never print unrelated mail.

## 6. Bounded non-destructive object proof

The standard every authz test inherits (the source briefed this verbatim to every
subagent — so does the orchestrator's `[CONSTRAINTS]` field):

- No deletion, lockout, denial of service, irreversible change, or spam.
- Non-destructive ≠ read-only: state-changing requests are in-bounds when the state
  change **is the mechanism**.
- Owned objects first; then at most **three non-owned test objects** — objects owned
  by our own second identity/tenant, never a real user's — with the smallest
  request that proves the boundary; restore reversible values; record every touched
  object ID in the test-objects registry. Real user data is non-negotiable #1 and
  no bounded-proof standard reaches it.
- Where program text restricts state-changing tests ("stop testing once a flaw
  could modify data"), the restriction **stands until parsed**: route the exact
  wording to `scope-parser` — the manifest may only tighten — and if the reading
  is genuinely contested, ask the human. A worker never reinterprets restrictive
  program text permissively on its own authority. A bounded proof that the manifest
  as parsed permits needs no vendor pre-authorization; one it forbids waits.

## 7. Verdict discipline

- Access work ends with the ACCESS MODE block recomputed from disk and the resource
  graph written — never from agent testimony. A subagent's claim that
  "authentication succeeded" is a hypothesis until a file on disk proves it.
- Walk thinness gets root-caused: *dead auth* (everything redirects to login) vs
  *un-provisioned surface* (few routes existed) demand different next intents.
