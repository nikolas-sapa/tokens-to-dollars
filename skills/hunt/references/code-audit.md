# Code audit — source-available programs

Method for auditing program source when the scope includes it (open-source
programs, source-available audits, leaked-code review under the source-leak
rules). Static by default; execution follows the sandbox gates. Distilled
from operator code-audit doctrine, retagged to G0–G3.

## Dual-track taint — both directions required

A taint claim settles only when BOTH directions check out:

1. **Forward (source → sink):** user-controlled input reaches the dangerous
   operation, with every transformation on the path named.
2. **Backward (sink → source):** the dangerous operation is actually
   reachable from an external entry point — route, message consumer, RPC,
   webhook, CLI invocation exposed to input.

A single direction is a `[H-n]` hint, never a finding. Message contracts,
RPC boundaries, queue payloads, and template contexts are propagation
edges — follow them across service boundaries.

## The missing-controls track

Injection hunting is half the audit. The other half is controls that
should exist and do not. Build the object × action matrix:

| Object \ Action | read | change | delete | approve | export |
|---|---|---|---|---|---|

For each cell ask: where is the check? Then hunt the recurring defect
shapes:

- **Batch endpoints that validate only the first ID** — iterate the array,
  the rest are unchecked.
- **Hidden in UI, unchecked on server** — the front end hides the button;
  the endpoint still answers.
- **Workflow state client-controlled** — the server trusts
  `status`/`step`/`role` fields in the request instead of its own state.
- **Check-then-act gaps** — authorization verified against object A, action
  performed on object B from the same request.
- **Default-allow branches** — unknown type/status falls through to the
  permissive path.

## When a sanitizer counts

A sanitizer/validator is a control only when ALL hold:

1. It runs on **every** path to the sink (including API, batch, import,
   webhook variants).
2. It is **semantically matched** to the sink (HTML-escaping does not
   protect SQL; SQL parameterization does not protect HTML).
3. It is **not undone** by downstream double-decode, split-rejoin,
   normalization order, or parser differentials.
4. It **fails closed** — unrecognized input is rejected, not passed.

Anything less is a filter to be characterized, not a control to be trusted —
and the report must say which property fails.

## Anti-hallucination rules

- **No invented call chains.** Every hop is cited file:line. If you cannot
  show the hop, the chain does not exist yet.
- **Dependency sinks are not reachable sinks.** A vulnerable function in a
  dependency matters only when the application calls it with influenced
  input — show the call path or downgrade to dependency-risk note.
- **Dead, test, example, and CLI-only code is not externally hittable** —
  verify the deployment wiring before claiming exposure.
- **Generated/vendored code is evidence about dependencies**, quote it as
  such, never as application logic.
- **The audit states what was NOT reviewed** — unread modules, generated
  clients, infra config outside the checkout. Blind spots are output.

## Tiered harness escalation (execution validation)

When a static hypothesis needs execution proof, escalate harness fidelity
in tiers instead of jumping at the full system:

1. **Single-function/unit harness** — drive the suspect function with the
   hostile input shape.
2. **Multi-component harness** — include the parser/framework layer that
   transforms input on the way in.
3. **Full-stack or VM replica** — only when the hypothesis requires real
   wiring.

A static hypothesis that was never execution-validated is noise-level
evidence; label it `Supported but not fully validated` at best. Coverage
gating: a harness that never reached the suspect code proves nothing —
demonstrate reach before counting the test.

## Evidence bar

file:line citations for both taint directions; the object×action matrix
with the missing cell identified; the sanitizer evaluation against the
four properties; harness output for execution-validated claims. Report
text distinguishes demonstrated, supported, and hypothetical exactly per
`verification.md` outcome classes.
