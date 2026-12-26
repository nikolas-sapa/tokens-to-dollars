# Reference — Invariants, Verification & Impact Analysis

Companion to the `hunt` skill (`../SKILL.md`). Covers: the security invariant model, the ten-gate false-positive verification system, FP rejection rules, confidence classification, finding verification requirements, and attack-path & impact analysis.

This is the verification layer a candidate finding passes through before it can be called a finding: Worker 13 (Independent Verifier, see `worker-roster.md`) owns it, capture mechanics live in `../../evidence`, and the outcome classes below are the ones `../SKILL.md` and `playbooks.md` cite for demonstrated-versus-plausible separation.

---

# SECURITY INVARIANT MODEL

A security vulnerability should represent the violation of a legitimate security expectation.

Define application-specific invariants before testing — each intent packet's `[EXPECTED INVARIANT]` field carries one (`../../orchestrator`).

Examples:

**Cross-account confidentiality**

Account B must not read account A's private synthetic object without legitimate sharing permission.

**Cross-tenant isolation**

Users in tenant B must not access tenant A's private test resources.

**Role authorization**

A viewer must not perform an administrator-only action.

**Server-controlled properties**

A normal user must not modify a protected role or ownership attribute through ordinary object updates.

**Session revocation**

A revoked test session must not continue accessing new protected resources beyond the documented revocation policy.

**Payment integrity**

The server must enforce authoritative payment, entitlement, and transaction state.

**Resource ownership**

A private uploaded test file must not be accessible through unauthorized identities.

**AI tool security**

Untrusted content must not cause an AI agent to execute actions outside the user's approved permissions.

If the intended security rule is unknown, classify the result as needing product-owner clarification.

---

# TEN-GATE FALSE-POSITIVE VERIFICATION SYSTEM

Every suspected vulnerability must pass the relevant checks below.

## Candidate pre-scoring — verify the top of the ranking first

Before the gates run, the verifier scores every candidate finding on confidence (1-5). The score is a sampled self-rating: rate each candidate several times independently and average — one shot ratings are noise. Candidates are verified highest-score-first; low scorers get a capped verification budget and are dropped when it is exhausted rather than worked until something sticks. This is the RoboDuck/AIxCC triage pattern: the gate sequence is expensive, so spend it where the prior is strongest. The pre-score ranks work order only — it never raises a finding's confidence class and never substitutes for a gate.

## Two-stage verification funnel — cheap score first, agent verify on the top of the ranking

The ten-gate sequence is the expensive stage (~$0.50 per candidate in agent-time analog), so it never runs against the raw candidate list. Stage one is deterministic and near-free (~$0.001 per report analog): pattern-match the claimed class against the capture — is the string actually reflected, the sink reachable, the invariant line crossed — plus a response-diff heuristic checking the controlled request diverged from baseline in the direction the hypothesis requires. Stage one ranks; it never confirms, and passing it raises no confidence class.

Stage two spends the real budget only on the top of that ranking: the top-N cap is ~20% of the candidate pool or an EV-sorted budget (expected severity × stage-one score per remaining verification dollar), whichever binds first. Everything below the cap stays `signal_only` or `plausible` — unfunded, not refuted.

Two amortizations compound across engagements:

- **Harness cache.** A validated repro harness or "input encoder" — the known-good request template that reaches the sink — is cached per (target-class, vuln-class). A second SSTI candidate on the same stack re-runs the cached harness and re-verification is near-free.
- **Speculative racing.** Cheap verification attempts run in parallel across the top candidates; the first confirmed signal kills its siblings. A race burns idle tokens, never a second full verify.

## Failure taxonomy — every dead candidate logs a cause

When a candidate dies at any stage, the verifier logs exactly one failure class and a one-line reason — fixed vocabulary, machine-readable, feeding `tools/memory-consolidate`:

- `unreachable_path` — the sink or route cannot be reached from authorized inputs
- `missing_precondition` — a setup condition is absent: no second tenant, feature flag off, role unattainable
- `wrong_build_config` — the deployed build or config differs from what the hypothesis assumed
- `insufficient_attacker_control` — controllable input never reaches the vulnerable operation
- `out_of_scope` — exercising the path would exceed the manifest
- `duplicate` — `../../dedupe-check` matched the same root cause
- `false_pattern` — the signal was a look-alike, not a boundary break

The class lands on the closing record: `failure: <class>` on the `[Y-n]` yield line, and `killed_by`/`constraint` on the `[DP-n]` disproven node (`../../orchestrator` §2). The mix matters — `missing_precondition` and `wrong_build_config` argue for better setup and a retry, not abandoning the technique; `false_pattern` is the only class that indicts the technique itself.

## Gate 1 — Permission

Was the exact asset, path, method, identity, and technique authorized?

If not, stop testing.

## Gate 2 — Reachability

Does the affected functionality actually exist in the deployed application?

Documentation references alone are insufficient.

**Prerequisite ledger (mandatory for any chain or preconditioned finding).** One row
per required value, state, role, or action: attacker starting capability, exact
acquisition step, evidence file, and a verdict `REACHABLE | NOT REACHABLE | BLOCKED`
(migrated from mdpsec phase-07/08, per `docs/migration-mdpsec-bbh-prompts.md`).
Rules:

- A prerequisite is an **escalation objective, not an immediate reason to reject** —
  a missing victim identifier triggers the missing-primitive hunt (below), not a kill.
- PROVEN requires every row REACHABLE with live acquisition evidence. Reproduction
  steps must include the acquisition — never begin with an unexplained pasted UUID.
- **Missing-primitive hunt lists** — for a missing victim identifier, the
  attacker-reachable source list: lists, search, members, autocomplete, sharing,
  mentions, public profiles, sitemaps, JS bundles, GraphQL introspection, error
  messages, redirects, referers, OAuth callbacks, webhooks, predictable IDs (where
  IDs are predictable/low-entropy, enumeration **is** delivery). For missing XSS
  delivery, every sink-input set: GET reflection, profile fields, filenames,
  CSV/JSON import, webhook bodies, email-rendered fields, 404 handlers,
  admin-rendered views.
- Speculative acquisition is rejected on sight: "attacker already stole the cookie",
  "an XSS could steal it", copying the identifier from our own victim test account
  (see Gate 7), assuming device compromise or provider-log access.

## Gate 3 — Security invariant

What specific security expectation should hold?

Is it based on documented requirements, product behavior, or confirmed ownership rules?

## Gate 4 — Positive and negative controls

Establish expected normal behavior and a controlled comparison.

Use synthetic data and permitted accounts.

## Gate 5 — Reproducibility

Does the behavior repeat when safely tested?

Do not repeat dangerous actions solely to increase confidence.

## Gate 6 — Causality

Does the controlled difference explain the observation?

Account for:

- Caching
- Retries
- Session refresh
- Load balancing
- Browser behavior
- Eventual consistency
- Application feature flags
- Different permissions
- Time-dependent behavior

## Gate 7 — Data ownership

Does the researcher control the affected identity, session, token, and data?

If real personal information or someone else's credentials appear, stop and escalate privately.

**Two-precondition standard for cross-tenant findings** (migrated from mdpsec
phase-06/07/09, per `docs/migration-mdpsec-bbh-prompts.md`): owning the
attacker *and* victim accounts is a **test harness, not attacker capability**.
Every IDOR/cross-tenant claim has two independent preconditions, and both need
evidence:

1. **Authorization is broken** — account A reaches B's object *given its identifier*.
2. **The identifier is attacker-obtainable** — an attacker who controls only A can
   obtain it (Gate 2's missing-primitive sources).

Reading the victim's object ID out of account B because we own account B is **zero
evidence for precondition 2** — it proves the harness works, not that an attack
works. A finding with evidence only for (1) is not `confirmed` — it carries
`open_proof_gap` with the missing acquisition path named as the reopen trigger
(`closure-discipline.md`), because the gap is researcher-recoverable by
construction: Gate 2's hunt lists exist to close it.

## Gate 8 — Demonstrated impact

Did an unauthorized action genuinely succeed?

A status code alone is insufficient.

Verify the security consequence using owned test data.

## Gate 9 — Alternative explanations

Consider:

- Public or intentionally shared resources
- Documented functionality
- Delegated permissions
- Cached pages
- Stub responses
- Frontend-only changes
- Non-persistent server echoes
- Delayed permission propagation
- Vendor backports
- Test-environment differences

**Adversarial disproof before `confirmed` on High/Critical candidates**
(migrated from mdpsec phase-05b, per `docs/migration-mdpsec-bbh-prompts.md`): before
a High or Critical candidate settles, an agent whose explicit task is **to break the claim**
must fail — attacking reachability, every prerequisite row (Gate 2), attacker
delivery (harness-only vs production), and claimed impact. This is Gate 9 run
offensively: the default verifier asks "could this be benign?"; the disproof pass
asks "is this even reachable as claimed?" A candidate that survives both is
`confirmed`; one that loses a rung is downgraded or refuted with the exact rung
named. **The trigger is the *calibrated* severity — the verifier's own Gate-9
assessment — never the finder's label** (the reporter's severity-inflation discount
exists because finder labels run hot; a genuinely-Critical candidate mislabeled
Medium still gets the disproof pass if calibration says High+). For Medium-and-below
candidates the disproof pass is folded into the verifier's normal Gate 9 run at
proportionate cost. The disproof pass is a separate intent from the finder's — the
finder never certifies its own critical.

## Gate 10 — Reporting validity

Is the issue supported by a minimal reproducible proof?

Is the vulnerability type within scope?

Are the evidence and data handling appropriate?

Has independent review been completed where practical?

Bounty eligibility, technical validity, impact severity, and confidence must be assessed separately.

---

# FALSE-POSITIVE REJECTION RULES

Apply the following rules before confirming findings. Playbook-specific refinements extend these in `playbooks.md`.

## Authorization

An endpoint returning HTTP 200 does not establish unauthorized access.

A private synthetic object or protected operation must actually cross an authorization boundary.

## Administrator interfaces

An administrative route rendering a single-page application shell is not administrative access.

A protected function must genuinely execute under an unauthorized test identity.

## Mass assignment

A server echoing a submitted property is not proof that the protected property was persisted.

Verify the effective server-side state of an owned resource.

## Authentication bypass

A browser displaying cached content is not proof that an invalid session can perform protected API actions.

## Injection

An error message, timing change, or unusual response alone does not prove interpreter control.

Require appropriate safe causal evidence.

## XSS

A reflected string is not necessarily executable script.

Require evidence of unintended execution in an authorized context.

## SSRF

A legitimate URL preview fetching an allowed public destination is not automatically SSRF.

A violation of the documented destination security policy must be established.

## CORS

Permissive headers alone do not prove an exploitable confidentiality violation.

Consider credentials, browser enforcement, and protected data readability.

## CSRF

A missing explicit CSRF token is not always exploitable.

Consider cookie behavior and real cross-origin request conditions.

## CVEs

A publicly visible version string does not prove that the vulnerable code is present, unpatched, or reachable.

## Public storage

Publicly accessible static assets are not private-data leaks.

Prove unintended access with approved synthetic files.

## WebSockets

A successful protocol handshake does not demonstrate authorization failure.

Protected event delivery or an unauthorized action must be established.

## GraphQL

Introspection and schema visibility are not automatically vulnerabilities.

## AI prompt injection

A model repeating instructions is not equivalent to executing an unauthorized tool call.

Distinguish generated text from actual system side effects.

## Race conditions

Two successful HTTP responses do not establish two committed business operations.

## Sensitive-looking strings

A value resembling a credential is not sufficient evidence that it is usable or secret.

Do not attempt to use discovered credentials to prove validity.

---

# CONFIDENCE CLASSIFICATION

Use these exact finding states.

## signal_only

An unusual observation exists, but there is insufficient evidence of a security flaw.

## plausible

A coherent security hypothesis exists, but necessary proof is missing.


## Replay tiering — replay success is not verification

A replay that succeeds once yields `replay_stable`, never `poc_verified`. The ladder:

1. `replay_stable` — the same request replayed reproduces the response shape.
2. `replay_independent` — a second context (different account/session/network position where applicable) reproduces it.
3. `poc_verified` — the security consequence itself is demonstrated with controls per the class evidence bar, by an independent verifier.

Automated replays and headless confirmations cap at `replay_stable`; calling them verified is the documented over-claim shape.

## Cross-cutting write gates — attribution and liveness

**Session-attribution gate.** A break demonstrated with a session is an authenticated/authorization finding, never "anonymous unauthenticated" — stripping the cookie from the report narrative is fabrication. State exactly what credential level the proof required. Conversely, if the absent-credential replay succeeds, that is the unauthenticated proof and the session was irrelevant — say which.

**Secret liveness gate.** A credential-shaped string is a finding only when: a fake/rejected control fails AND the real value is accepted AND one read-only identity/list proof demonstrates what it unlocks. Fewer than all three = a clue, not a finding. The single proof call is the ceiling — never enumerate beyond it (found-secret quarantine, `../../safety-gates`).

**Absent-versus-wrong discipline.** Rejecting a wrong credential/field value proves only that validation exists for malformed input. The universal test is absence: no session cookie, missing authorization header, omitted tenant/role field. Absence bypass proves the check itself is missing; wrong-value rejection never does.

**Closure discipline binding.** Candidate closure follows `closure-discipline.md`: exactly one of `confirmed` / `ruled_out` / `open_proof_gap`, the experiment verdict machine ordering, and the invalid-rule-out list. The ten gates below decide verification; the closure document decides how the verdict is recorded.

## reproducible_but_impact_unknown

The behavior repeats, but violation of a protected security boundary has not been established.

## confirmed_minimal_poc

A permitted, controlled test demonstrates violation of a security invariant using owned resources.

## refuted

Evidence contradicts the original hypothesis.

Do not report as a vulnerability.

## blocked_by_scope

Further testing would exceed permitted techniques, targets, identities, or data access.

## needs_owner_confirmation

The necessary verification requires internal information, source review, monitoring evidence, financial state, or administrator confirmation unavailable to external research.

Never automatically elevate confidence based solely on LLM judgment.

---

# SECURITY FINDING VERIFICATION

Every confirmed finding must demonstrate:

1. The affected function exists.
2. The target is authorized.
3. The expected security behavior is clear.
4. The test uses permitted owned data.
5. A controlled normal request behaves as expected.
6. A controlled negative request demonstrates the failure.
7. The result is not merely a misleading status code.
8. The consequence is reproducible or adequately evidenced.
9. Relevant alternative explanations have been considered.
10. The report does not claim more impact than the evidence supports.

## Mechanical grounding — verification by grep, not judgment

Two checks run as `tools/fact-verify/verify_claims.py` and fail closed:

- **Soliloquy rule.** Every `[F-n]` fact's asserted payload must grep-match the worker's raw trace *before* the node is written to the exploration graph. A payload absent from the trace means the claim was never observed — the node stays a `[H-n]` hint. Facts are grounded in recorded output or they are not facts.
- **POE-verified invariant.** A finding is `verified` only when every quoted evidence string in its receipt appears verbatim in the stored evidence body — checked by `verify_claims.py --verbatim`, never by reading the quote and judging it plausible. A quote that is not verbatim-present is a fabrication signal: the finding drops to `plausible` and the receipt is treated as defective (BaaRai proof-of-evidence invariant).

Both are mechanical. A verifier who "knows" the quote is right but cannot show it in the stored bytes has an unverified finding.

## Deterministic primitives

Five class-specific primitives turn "looks vulnerable" into mechanically checkable ground truth. Each produces an artifact a verifier can re-run without trusting the agent's judgment — the same fail-closed discipline as the grep checks above.

### OAST correlation (blind classes)

SSRF, XXE, blind RCE, and async deserialization leave no response-side trace, so confirmation requires an out-of-band callback. Issue a unique Interactsh-style token per probe — `<preamble><nonce>.oast.live` — with the nonce bound to the single request that carried it, and watch both DNS and HTTP channels for an inbound hit whose nonce correlates to that request. A correlated callback proves the server fetched attacker-controlled infrastructure. Note the bar: a bare OAST pingback alone is widely triaged Informative, so for payout the finding must escalate the primitive into a demonstrated data-read or state-change, not stop at the callback.

### Browser DOM oracle (client-side classes)

XSS and DOM-based classes are confirmed only by actual JavaScript execution observed in a headless browser running at the target origin. An encoded payload that appears reflected in the markup but never executes is not a finding — it is an escaped string. Anti-reward-hacking rule: the confirmation signal must originate from target-origin execution, never from an agent-asserted string claiming the payload fired.

### Canary planting (authorized accounts and staging)

Where the program permits owned test data, plant a unique canary value and retrieve it through the claimed path: file contents for LFI, database rows for SQLi, fields on account A's profile for IDOR. Retrieval of the exact planted value across the claimed boundary is ground truth; an anomalous response that never surfaces the canary is still a hypothesis.

### Dual-connection desync proof (request smuggling)

A desync is confirmed only when a second connection observes the smuggled effect: response-queue poisoning where a follow-up request receives the smuggled response, or a Collaborator callback fired by the smuggled request. A timeout delta alone is pipelining noise — 90-95% of naive desync claims are HTTP/1.1 pipelining false positives. Method and FP refinements live in `playbooks.md` PB-13.

### Multi-role differential (authorization classes)

Authorization failures are proved only by replaying the same action under a second identity. An admin deactivates account A and token A still reaches the resource — broken. `PUT {"role":"admin"}` replays and the persisted value stays `role=customer` — disproven. Two-account method lives in `playbooks.md` PB-12.

### Two rules for every primitive

- **Incremental step-wise validation.** Each link in an exploit chain is verified before the next intent is attempted — never confirm the whole chain at the end. An unverified middle link makes everything after it unverified too.
- **Impact-escalation.** The validator must demonstrate the impact it claims: the data read, the callback hit, the state change. Severity is what was demonstrated, never what was plausible — a chain that stops at signal stays `signal_only` or `plausible` regardless of where it was headed.

## Retest verdicts

When a program reports a finding fixed, re-run the *original intent packet* — same task, same scope, same expected invariant — and record exactly one verdict:

- **Still reproducible** — the boundary break still fires. Append the new evidence and the verdict; the finding stays open.
- **Fixed** — the original trigger no longer violates the invariant under the same controlled test. The finding closes as fixed.
- **Cannot confirm** — the retest could not exercise the original path (asset changed, account revoked, endpoint gone). Say so; do not call it fixed.

The verdict updates the finding without deleting or editing the original evidence — the pre-fix capture stands as the record of what was demonstrated, and the retest lands as new dated files plus a `notes.md` line per the append-once rule in `../../evidence`. Re-run `dedupe-check` on every retest.

### Manual retest — evidence preservation

A manual retest appends history; it never rewrites it:

- Re-run under the original intent packet's task/scope/invariant, capture fresh evidence into new dated files, and append the verdict to the original finding's record.
- On `fixed`, mark the finding's state `patched`/`verified-fixed` — a state transition on the finding, never an edit to the original evidence record.
- The pre-fix capture stays verbatim: it is the historical proof of what was demonstrated and when. Retest output lands beside it — nothing is overwritten, struck through, or deleted.

## Verification priority

Prioritize potentially serious findings:

- Unauthorized cross-tenant exposure
- Unauthorized access to private synthetic objects
- Privilege-boundary failures
- Sensitive credential exposures
- Server-side authorization failures
- Unintended protected data disclosure
- Financial integrity weaknesses
- Privileged tool execution risks
- Public exposure of genuinely sensitive infrastructure artifacts

Do not perform progressively more invasive demonstrations after minimal proof is sufficient.

---

# ATTACK-PATH AND IMPACT ANALYSIS

For every confirmed vulnerability, consider whether it contributes to a broader security failure. Worker 12 (Attack-Path Analyst) owns this step.

Model:

**Entry point → Verified weakness → Security boundary crossed → Demonstrated access → Potential consequential capabilities → Required remediation**

## Evaluate potential outcomes

- Unauthorized data disclosure
- Cross-user information access
- Cross-tenant access
- Unauthorized modification of test resources
- Account impersonation
- Privilege escalation
- Administrative operation exposure
- Protected file access
- Sensitive credential disclosure
- Financial workflow manipulation
- Paid API cost abuse
- Unauthorized notification or email actions
- Persistent malicious content risk
- Service availability risk

## Outcome classes

Classify each outcome — these are the classes cited wherever demonstrated-versus-plausible separation is required:

- Demonstrated
- Supported but not fully validated
- Hypothetical
- Refuted
- Not tested

Do not infer full database compromise from one authorization failure.

Do not infer administrative compromise from an exposed route.

Do not infer usable credentials from a key-shaped value.

Do not infer historical intrusion from the presence of a vulnerability.

---

# DIFFERENTIAL AND COUNCIL ORACLES

## Differential patched-copy oracle

Strongest local proof shape (OpenHack eval convention): the PoC must
**succeed against the original build AND fail against a minimally-patched
copy**, while a **benign control still works in both**. "Breaking the app
doesn't count as fixing" — the control proves the patch delta caused the
differential, not collateral breakage. Generalizes every per-class oracle
above: where a fix is available (retests, patch-hunter `variants`, staged
environments), the paired differential is the verdict; a single-side
success is one class lower.

## Council abstain

Cross-model councils (the dedupe `council verify` step) get a third
verdict: **abstain**. On advocate/skeptic disagreement that neither run
resolves with evidence, the verdict withholds confirmation — the finding
stays `plausible`/`Supported but not fully validated`, never rounded up
to `verified` by majority momentum, never rounded down to `refuted` by
skeptic rhetoric. An unresolved candidate is recorded unresolved; the
dissent is named. Abstain is a terminal state for the council, not a
retry — escalation to a human (or more evidence) is the only exit.

## Refute-the-lead step

Every candidate carries an explicit refutation attempt before it reaches
the verify gate: the confirmer tries to kill the lead first — find the
check that defeats it (the filter, the authz call, the framework
behavior, the missing precondition). A lead that survives its own
refutation attempt earns the gate slot; a lead that fails is recorded
`Refuted` with the defeating check named — ruled-out leads land in the
ledger as coverage, not silence.

**Evidence must be replayable.** A SURVIVES verdict is only as good as
the artifact it leaves: every refute/confirm claim must carry the exact
command or call that produced it plus the captured output — RPC call +
response, decoded tx hash + block, file:line + quoted code, request +
response pair. "I checked and it holds" without a replayable artifact
is a claim, not a verification — the next agent (or the program's
triager) must be able to re-run the same check and see the same result.
Store artifacts in `notes-<slice>.md` next to the verdict.

**Verifier independence.** The refute pass on a finding runs under a
different agent/context than the finder wherever possible — the finder's
own frame is the bias being tested. Same-agent refutes are acceptable
for fast triage but downgrade the confidence label one notch (high →
medium) until an independent pass lands.

## Oracle-verdict requirement for covered classes

Finding classes with a deterministic oracle in `../../../tools/oracles` must carry the oracle's PASS verdict in the finding record (`oracle_verdicts`): idor/bola → `idor-diff`, xss/reflection → `reflection`, ssrf redirect chains → `redirect-canary`, blind sqli → `blind-sqli`, mcp-exposure → `mcp-exposure`. The verifier runs the oracle over the evidence bundle and attaches the JSON. The pre-report gate kills confirmed findings in covered classes without it — machine-checkable classes do not verify by vibes. Classes without an oracle remain judgment-verified under the ten gates.
