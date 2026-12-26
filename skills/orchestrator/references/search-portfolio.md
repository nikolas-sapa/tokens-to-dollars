# Search portfolio — mechanism-family exploration control

Provenance: migrated from mdpsec/bug-bounty-hunting-prompts, phase-05b-critical
("approaches.jsonl"), distilled per `docs/migration-mdpsec-bbh-prompts.md`.

Agent hunts fail predictably when workers pile onto one lead: three agents verify
the same hypothesis while an unexplored family holds the actual critical. The
exploration graph records *what happened*; the portfolio controls *where the next
intent goes*. The orchestrator (or a solo worker, inline) maintains it as a
portfolio of **mechanism families**, not agent-to-class assignments.

## The portfolio ledger

One table per engagement (section in the exploration graph or a sibling file,
`memory/targets/<program>/portfolio.md`):

```
| family | mechanism | surface | status | evidence | blocker | next_test |
```

`status ∈ unexplored | active | blocked | partial | confirmed` — closed set, same
discipline as coverage states.

- **family** = mechanism family (e.g. identity-boundary, parser-confusion,
  trust-boundary transport, money-invariant, cache/desync, agent-tool-authz), not a
  checklist row. The 110-check catalogue enumerates checks; families organize them
  into campaigns.
- **mechanism** = the concrete route within the family currently being worked.

## Convergence redirect

When two or more active intents converge on one family, the **next** dispatch goes
to an underexplored family — keep multiple *incompatible* routes alive across
rounds. Convergence is evidence of a crowded surface, not a reason to add a third
worker to it. This slots into the deterministic routing FSM as a dispatch input:
routing reads the portfolio before it reads the worker pool.

## Blocked reopening — the material-novelty rule

Reopening a `blocked` family requires a **materially new mechanism, input path,
consumer, or chain** — not more effort on the same route. "We could try harder" is
not a reopening condition; a new taint edge, a new attacker-controlled value
lifetime, or a new downstream consumer is. This mirrors the `[DP-n]` constraint
rule: rejected PoCs emit `[CONSTRAINTS]`; the portfolio records which constraint
each blocked family died on.

## Primitive discipline (per active mechanism)

For every concrete primitive under test, enumerate before probing:

- attacker-controlled values and their **lifetime** (request-scoped, session,
  persistent, cross-user);
- affected objects and trust boundaries;
- downstream consumers — caches, persistent state, identity changes, async jobs,
  parsers, callbacks, dynamic dispatch, privileged operations.

The chain opportunities live in the consumers list, not the primitive itself.

## Discovery/investigation split

Stateful interactive work (browser sessions, multi-step flows) runs serially in the
controller; stateless investigation runs as parallel intents with a hard boundary:
workers never touch the controller's live browser session. This repo's version: the
Browser Worker role owns stateful intents; all other workers get stateless intents
with copied credentials stamped by the session-broker/wrap at the tool layer (the
worker's context never holds a credential — that is session-broker's whole point),
never the live session.

## End-of-round discipline

Round ends: update every row's status from evidence (never from intent), record
`next_test` for every `active` and `partial` row, and re-check convergence before
the next ready-wave. Confirmed rows graduate into findings; the portfolio never
holds a confirmed result — it hands it to the exploration graph and marks the row.
