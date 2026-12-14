# tools/oracles — deterministic verification oracles

Machine-checkable judgments over offline evidence captures. Each oracle
consumes verbatim request/response files (per `skills/evidence`) and emits
PASS / FAIL / INCONCLUSIVE with reasoning — replacing verifier vibes with
mechanical checks. Never touches the network.

## The oracles

| Oracle | Question answered |
|---|---|
| `reflection` | Does the canary survive into the response, and in what parse context? Reflection alone never PASSes — execution needs the markup oracle. |
| `redirect-canary` | Did the server-side fetcher actually follow the redirect to the controlled endpoint? Requires the controlled marker in the follow capture. |
| `idor-diff` | Cross-account object access: control leg vs test leg, foreign object id confirmation, status-shape analysis. Server errors degrade to INCONCLUSIVE. |
| `blind-sqli` | Boolean differential: true vs false vs baseline. True-matches-baseline is the expected shape, strengthens rather than invalidates. |
| `mcp-exposure` | Unauthenticated tool-interface exposure (MCP tools/list, JSON-RPC shapes). Capability enumeration only — never invokes mutation tools. |

## Design rules

- **Offline only.** Oracles analyze evidence; workers gather it. An oracle
  never decides what to fetch.
- **INCONCLUSIVE is a verdict.** It is never rounded up to PASS. When the
  evidence cannot decide, the finding stays open_proof_gap.
- **Transport failure invalidates.** Server errors, redirects, and edge
  blocks degrade the verdict toward INCONCLUSIVE, never toward closure.
- **Output feeds the pre-report gate.** The finding record's evidence
  bundle should include oracle verdict JSON for the class where one exists.

## Usage

    python3 oracle.py <oracle> --args...
    python3 oracle.py list

Exit 0 always means the oracle ran; the verdict is in the JSON.
