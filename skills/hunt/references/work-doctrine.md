# Work doctrine — effort order, half-chain rules, response classes

How a worker sequences effort on a claimed surface. The catalogue says what
to check; the playbooks say how; this doctrine says in what order, when to
continue a chain, and when a surface is actually done. Distilled from
field-tested operator doctrine (hack-skills TEST_MATRIX/RED_TEAM), retagged
to the G0–G3 gates.

## Effort order

Work each surface in this order — highest signal per request first:

1. **Unauthenticated cross-subject access** — replay with credentials/fields
   ABSENT (the universal absent-vs-wrong check). Cheapest, highest-paying.
2. **Authentication/identity takeover paths** — reset, OTP, session, linking.
3. **Identifier swap** — IDOR/BOLA on owned cross-account object pairs.
4. **Object-graph walk** — pivot from one authorized object to adjacent
   objects, tenants, collections, exports.
5. **Injection classes — only on differential surfaces** (see below). Never
   spray payloads at surfaces that have not been classified.
6. **Keys, salts, client-side secrets** — JS mining, then the liveness gate.
7. **Business-logic invariants** — money, quota, state machine (PB-19).

## Response classification — before any payload

Classify every endpoint response before spending probes:

| Class | Shape | Meaning for effort |
|---|---|---|
| Login gate | Redirect/401/403 uniform for all unauthenticated requests | Authentication surface, not a differential surface — no injection probes until authnz questions are answered |
| Differential surface | Response content varies with input identity/object/parameters (including an *empty list* — empty means the query ran) | The interesting surface: parameters are read, objects are fetched, injection classes apply |
| Unauth exception | Endpoint answers meaningfully without any session | Investigate immediately: is this intended-public or a missing check? |

A 404/500/timeout tells you nothing about authorization. A `200` whose body
says `window.location=/Error/UnauthorizedAccess` is a denial, not access.

## Half-chain rules — never stop at half a chain

A partial primitive is not a finding, but it is not nothing either. Each
half-chain has a defined continuation:

| Half-chain | Continuation question |
|---|---|
| Upload accepted and stored | Where is it served/processed — does it reach executable content, SSRF, or a business-IDOR on the object? |
| OTP/code is sent | Does the code return in-band (response, email body leak), and is it bound to the account/action it was issued for? |
| Secret copied from JS/leak | Liveness gate: fake-rejected + real-accepted + one read-only identity proof — else it is a clue, not a finding |
| Reflected input survives | Does it execute (XSS oracle), exfiltrate (dangling markup), or reach a second parser (SSTI)? Reflection alone is not the chain end |
| SSRF egress confirmed | What internal reach does the position grant — fingerprint, then read-level internal proof |
| Password reset token issued | Is it bound, expiring, single-use, revoked on change — and does it leak anywhere? |
| Debug/admin interface found | What operation does it actually authorize — presence is inventory, operation is impact |

Stopping at a half-chain without recording the continuation question is a
coverage failure; record it as `needs_follow_up`, not silence.

## Done means — per class

| Class | Done means |
|---|---|
| Authz/IDOR | Both directions tested (A→B, B→A), absent-credential replay, collection versus detail compared, negative result recorded with conditions |
| Injection | Differential surface confirmed, interpreter boundary proven or ruled out with a control pair, encoding variants exhausted or constraint recorded |
| Auth/session | Reset/OTP/session/linking each carry a verdict with the binding tests run |
| Business logic | Every named invariant has a verdict; unnamed-invariant surfaces are not "done" |
| Recon surface | Asset graph updated, logical services deduped, blind spots written down |

## Pre-conclusion self-check

Before declaring any surface exhausted or any hypothesis dead:

1. Did I test the ABSENT case, not just wrong values?
2. Did I probe both verbs/methods where the framework distinguishes them?
3. Did I distinguish a WAF/edge block from an application answer (header
   union, error shape)?
4. Did I confirm the parameter is actually read (differential response)?
5. Did I name the rival explanation for what I observed?
6. Is my negative result recorded with the conditions it holds under?
7. Am I about to write "not vulnerable" when I mean "not tested"?
8. Did the evidence land verbatim, or am I remembering it?

## Reproduction windows and concurrency shapes

- Races and overflows reproduce best off-peak (03:00-05:00 target-local) and immediately after deploys; rate-limit burst windows are ≤30s against 60s sliding counters; re-test authorization surfaces within 24-48h of a feature shipping or a JS bundle changing.
- Multi-device/multi-session concurrency: checks evaluated at sheet-open or flow-start do not re-fire at completion — N sessions each completing the same first-time/one-time action can stack the benefit. Test with owned accounts only; real money movement needs program coordination.
