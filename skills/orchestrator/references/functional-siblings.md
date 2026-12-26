# Functional siblings — in-scope surface admission rule

Provenance: migrated from mdpsec/bug-bounty-hunting-prompts, phase-00-recon /
phase-04a-scope, distilled per `docs/migration-mdpsec-bbh-prompts.md`.

A **functional sibling** is a first-party host the listed application directly uses
in its own flows — `auth.X`, `api.X`, `id.X`, `account.X`, `portal.X` for a program
listing `X`. Hunters historically under-test these because automated scope tools
flag them as "discovered, not listed" — while the actual app's login, tokens, and
API calls run through them.

## Admission rule

A sibling host enters the asset graph as in-scope attack surface **only with flow
evidence**: an observed request from the listed application's own traffic (browser
flow capture, mobile traffic, or an API contract the app itself loads) showing the
sibling serving the listed app. Recorded as:

```
- [AS-n] subdomain: auth.X — functional sibling; role: auth (flow evidence: evidence/<finding-id>/request.txt)
```

with the sibling-role table kept in the target profile:

```
host<TAB>role<TAB>flow evidence
```

**Never qualifies:** passive DNS similarity, certificate SAN overlap, a suggestive
hostname, grep hits in JS, or "it looks like their stack." Discovery produces
hypotheses, never scope — the manifest is the only scope authority, and this rule
governs *which manifest entries are actually load-bearing surface*, nothing more.

## Recon doctrine the rule carries with it

1. **Recon produces hypotheses, never findings.** Every candidate operation
   discovered in recon enters the exploration graph as a hypothesis with target
   classes attached — a *test-plan input*, not a finding. "Recon never validates a
   suspected vulnerability" is a phase boundary the routing FSM enforces: recon
   intents cannot dispatch verification.
2. **Prioritized before enumerated.** On wildcard scope, enumerate with a host cap
   (source default: 200, calibrate to program) and sort by role tier —
   `app|api|auth|account|id|login|portal|dashboard|console|admin|sso|www` first.
   Tier-1 hosts with untested shapes are the highest-value closeout handoff item.
3. **API contracts never expand scope.** A spec without a base URL gets the
   observed in-scope origin — never the spec's declared server. Contracts inform
   hypothesis generation; they are not authorization.
4. **Named exclusions override siblings.** A host the manifest excludes stays
   excluded even with perfect flow evidence.
5. **Recon negatives are explicit.** Passive recon declares what it did *not* do
   (no fuzzing, no credential checks, no active scanning at G0) so downstream
   intents inherit honest blind spots, not implied coverage.
