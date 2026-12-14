# Closure discipline — confirmed / ruled_out / open_proof_gap

Every candidate, check, and surface ends in exactly one state. "Moved on"
is not a state. Adapted from field closure discipline (strix counterevidence
analysis, AI-cage three-verdict experiments); binding on all workers,
verifiers, and the coverage ledger.

## The three states

| State | Meaning | Requirement |
|---|---|---|
| `confirmed` | The security-boundary violation is demonstrated | Evidence bar of the class met: controls, verbatim captures, committed-state or consequence proof |
| `ruled_out` | A defined check refuted the hypothesis | The defeating control is named, the refuting evidence is stored, AND the rule-out is valid per the list below |
| `open_proof_gap` | Testing stopped without either | The missing evidence/permission/safety/owner-confirmation is named; the reopen trigger is recorded |

Missing information is never proof of safety. Difficulty is not a state.
Time pressure is not a state. A surface nobody finished is
`open_proof_gap`, and it appears in the coverage `STILL TODO` block.

## What does NOT rule out

None of these is a valid `ruled_out` reason — each leaves the candidate
`open_proof_gap`:

- **Generic trust in a helper or framework** — "the ORM handles it" without
  observing the control on this path.
- **A control on a different path** — the filter exists on the web form but
  the API path was never tested.
- **A control at the wrong time** — validation happens after the dangerous
  operation, or only on create not update.
- **A fail-open control** — the WAF/rule errors open under payload classes
  it cannot parse.
- **The safe sibling** — endpoint A is protected, endpoint B (same object
  family) was never tested.
- **Missing information** — "I don't know whether..." is a confession, not
  a refutation.
- **Difficulty or cost** — "exploiting this would be complex" is severity
  context, not closure.
- **Operator-configurable weakness** — "the admin could disable it" does
  not close a control that is absent in the observed configuration.
- **Internal-only reachability** — a boundary break reachable only from an
  internal position is still a boundary break; scope it, don't close it.
- **A negative probe** — absence of the bleed oracle can mean the decoder,
  writer, or reader is missing, not that the boundary holds.

## Negative controls distinguish "control works" from "endpoint broken"

Before accepting a rule-out: run the negative control — a request that
*should* succeed if the endpoint is alive. If the benign request also
fails, the endpoint is broken or unreachable and nothing was ruled out.
Only when the benign control succeeds AND the attack shape is blocked does
the control demonstrate itself.

## The experiment verdict machine (authz/authz-class experiments)

For controlled authorization experiments the verdict is decided by rules,
in this order — transport failures and ambiguity always degrade toward
UNRESOLVED, never toward closure:

1. **Transport error, timeout, or ambiguous edge response** on either leg
   → `UNRESOLVED` (open_proof_gap). A 500/302/timeout proves nothing.
2. **Positive control must carry the planted marker.** If the control
   request itself does not behave as expected, the experiment is invalid
   → `UNRESOLVED`.
3. **Compare fingerprints.** If the control and test responses are
   byte-identical, nothing was tested → `UNRESOLVED` (or a broken
   experiment).
4. **State-change checks re-read state before checking markers** — the
   committed-state read happens first; marker checks second.
5. **`DISPROVEN` (ruled_out) only when** the test fingerprints match the
   denial shape exactly AND both legs demonstrably reached the origin
   (not the edge cache/WAF — use the telltale-header union).
6. **`CONFIRMED` only when** the test leg returns the protected content or
   commits the forbidden state AND the control leg does not.
7. Everything else → `UNRESOLVED` with the gap named.

## Closure records carry conditions

Every negative result records the conditions it holds under: version,
configuration, role, tenant state, feature flags, environment, date. A
rule-out is a conditional fact: "holds while <conditions>". The reopen
trigger (new version, config change, new endpoint in family) is written
into the coverage note so the ledger knows when the closure expires.

## Chain and escalation rule

An `open_proof_gap` item blocks surface closure but not the engagement;
it is carried in `STILL TODO` and the planner may reopen it when its
trigger fires. A candidate that survives its own refute-the-lead attempt
with all controls valid earns verification effort; one that cannot be
refuted OR confirmed after budget exhaustion stays `open_proof_gap` — it
is never rounded up to confirmed and never silently dropped.
