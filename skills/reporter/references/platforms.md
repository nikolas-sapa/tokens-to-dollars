# Platform calibration and format economics

Load this when drafting for a specific platform or channel. Required
reading before the artifact is written — the gates in SKILL.md assume it.

## Per-platform calibration

| Platform | Severity model | Title convention | Required extras | Watch out for |
|---|---|---|---|---|
| HackerOne | Program's own severity table; weakness dropdown must match report class | `[Class] on <host> allows <impact>` | Weakness (CWE) field, impact text box | Severity inflation is the #1 credibility killer with H1 triage |
| Bugcrowd | VRT — cite the VRT node and resulting P-level | Same as H1 | VRT category, target picker, CVSS if asked | Wrong VRT node = bounce before technical review |
| Intigriti | Program severity table, CVSS fallback | `[asset] - [vuln] - /endpoint` | Endpoint + weakness fields, researcher notes | Programs here run lean triage; sloppy repro = instant N/A. Validate the PoC on a fresh account / clean instance before drafting |
| YesWeHack | CVSS score + vector required in the form | Same as H1, French accepted on FR programs | CVSS base + vector string, CWE | Form blocks submission without a valid vector |
| Immunefi | Impact tiers priced in USD of funds at risk | `[Contract/function] <class> leads to <fund impact>` | Fork-test PoC at pinned block, decoded tx trace, funds-at-risk math, chain + block stated | "Theoretical" impact tiers are rejected; price from on-chain state, show the math |
| GHSA (GitHub private advisory) | Reporter picks a severity label; maintainer may override | `[Bug class] in <component>: <impact>` | Affected version/commit range, CWE optional, PoC in body | Markdown IS rendered here (unlike email plaintext — use it); advisory stays private until maintainer publishes; don't also file a public issue |

### Hard schema constraints — bounce-on-upload limits

- **Intigriti:** minimal-dependency PoC scripts (no framework setup); raw
  HTTP request/response pairs mandatory in the body — raw TCP dumps where
  the bug is non-HTTP. AI-use disclosure block is mandatory platform-wide:
  treat `ai_disclosure` as always `required` here.
- **Bugcrowd:** 25k-char description cap — tighten prose, move dumps to
  attachments; VRT-mapped severity; up to 20 attachments, each <400MB;
  files >100MB go on Vimeo only.
- **HackerOne:** direct uploads only — third-party hosting (YouTube,
  Imgur, Drive links) is a CoC violation on every platform; video-only
  PoC is ineligible, written steps must stand alone.
- **YesWeHack:** structured fields, not one body blob — assets,
  endpoints, payloads, environment, auth context each get their field.
- **Immunefi:** English only; local-fork runnable PoC (Foundry/Hardhat
  project, runs end-to-end); dashboard-only submission, no email channel.

Evidence hygiene, all platforms: never host evidence on third-party
platforms — direct upload or it does not ship; redact cookies, tokens,
and third-party PII from captures before upload. Answer NMI
(needs-more-info) in precise human prose, fast — Google VRP's 1.2x
multiplier wants replies inside ~3 workdays.

## Submission-channel bars — per-program hard formats

Some programs reject on format before content is read. Check the manifest
for these before drafting the artifact:

- **Google (VRP + Cloud VRP):** final reward multiplies ×0.8 / ×1.0 / ×1.2
  on the seven-dimension rubric (see `../hunt/references/playbooks.md`
  PART 2 — description, preconditions, impact, repro steps, target info,
  repro output, responsiveness). "Exceptional" wants an **automated PoC
  when possible**: must run in a Debian-based env (they sandbox-run it —
  Cloud Shell), minimal deps (prefer Python `requests` over exotic libs —
  they may ask you to rewrite if they can't verify dependency safety),
  **no Selenium/browser automation** (they want the underlying API calls),
  and it must accept **their own cookies/credentials** — never embed yours.
  Short unlisted-YouTube video is a bonus. "AI slop" — non-technical or
  factually wrong responses — is a scored-down responsiveness dimension.
- **Plaintext-channel programs (e.g. Safe Foundation):** email channel
  with **no attachments, no external links — auto-rejected**. The entire
  report body + PoC must be inline plain text. Manifest `contact` block
  carries the format flag.
- **Email-channel reports are STRICT ASCII plaintext — zero markdown
  syntax.** No `##`/`#` headers (use `N. Title` or `SECTION NAME:`), no
  `**bold**`, no ``` fences (paste code/log output as bare lines), no
  backticks (identifiers stay bare), no `—`/`–`/`‖`/`→` unicode
  (use `-`, `||`, `->`). The file must be truly copy-paste: line 1
  `To:`, line 2 `Subject:`, then the body — no placeholders, no
  signature block, no internal notes. Verify with a residue grep
  (`[`*#—‖`]`) before presenting.
- **Form-channel reports (GHSA, web forms) are FIELD-MAPPED copy blocks.**
  Forms have per-field boxes (GHSA: Title, Summary, Details, Proof of
  concept, Impact, plus dropdown metadata) — a single linear body forces
  the human to re-slice by hand. Emit ONE plaintext file with one block
  per form field, each block delimited exactly as:
  `===== <FIELD NAME> =====` on its own line, then the bare field text,
  then a blank line. Never use tables for content the human must copy —
  tables are for analysis, not submission artifacts. End the file with a
  `===== FORM METADATA =====` block listing the non-text fields one per
  line (`severity: High`, `cvss: CVSS:3.1/...`, `cwe: CWE-367`,
  `ecosystem: Other`, `affected: ...`, `ai-checkbox: YES/NO`) so the
  human can work top-to-bottom without scrolling back.
- **Version-pinned scope (Safe-style):** scope lists exact contract/module
  versions — a bug already fixed in a newer released version is excluded.
  Check the deployed/released version against the pinned list before
  drafting; a mismatch kills the report.
- **Fee-gated submissions (e.g. Lombard on Immunefi):** a non-refundable
  submission fee is required for the report to be reviewed — flag to the
  human before drafting; paying a platform fee is their decision, never
  the tool's.
- **KYC-before-payout (most Immunefi programs):** noted in the manifest;
  surface it in the checklist line so the human knows the payout path
  needs identity docs.

## Triage economics — platform precision gates (Nov 2026)

Every platform now gates throughput on rolling precision. The pipeline
must score an account's standing before each submission and feed the
numbers to the orchestrator's circuit breakers. N/A elimination matters
more than duplicate elimination — dups cost $0 but mostly spare the
account; N/A/invalid closures trigger the cliffs.

| Platform | Gate (rolling) | Break-even precision | Consequence below | Recovery lane |
|---|---|---|---|---|
| HackerOne | Signal slider −1.0…7.0; 3 shared trial reports below gate | p ≥ (S+5)/12 (S=0→41.7%, 1→50%, 2→58.3%, 7→100%) | 3rd trial submit → 90-day pause on gated programs | Any Triaged/Resolved (incl. VDP) resets trials to 3, lifts pause |
| Bugcrowd | >50% accuracy over 90d at ≥10 subs; **N/A counts as rejection** since Oct 2026 | >50% | 6 subs/wk cap ≥7 days; 10 consecutive invalid → review + 30-day suspension | VDPs exempt from throttle; rebuild via unique P1–P3 on VDP |
| Intigriti | Validity Ratio over last-20 processed (Informative neutral) | <20%→1 slot; 20–40%→3; 40–60%→5; 60–80%→7; **≥80%→Unlimited** | Concurrency cap on open Triage reports (Little's Law: at 5d triage, 70% validity ≈ <10 subs/wk) | Unmanaged VDPs don't consume slots; clear NMI threads fast (they hold slots) |
| YesWeHack | Credits: −1C submit; +2C accepted (+sev bonus); −3C invalid/OOS; −4C spam | ~43–48% acceptance solvency | Balance 0 → 15-day freeze; AI-slop = Severity 7 (all ethical points gone) | Dojo challenges KYC-exempt; dup/informative refund +1C (net 0) |

Standing rules:
- **Human-in-the-loop is mandatory** — H1 bans fully autonomous
  submission, Intigriti requires disclosed AI use + human replies to
  triagers (no raw LLM text in replies), YWH Sev-7 for unverified slop,
  Bugcrowd expects AI but bans farming. The human reviews and sends —
  always.
- **Duplicates pay $0 cash everywhere** but mostly don't damage the
  account (YWH refunds the credit; H1 refunds the trial report if
  pre-disclosure; Intigriti counts valid dups positive). First-valid
  wins — never race a stub.
- **Pay-on-triage > pay-on-resolution** for cash velocity: exposure
  debt means >60% of criticals sit unresolved months; on
  pay-on-resolution programs cash strands and unpatched bugs multiply
  dup collisions. Prefer pay-on-triage targets when ranking.
- **All money is acceptable.** The gate rejects non-bugs, not small
  bounties — a real $50 bug is reported honestly at $50 severity. Never
  discard a verified finding because the payout tier is low; bundle it
  or report it solo at its honest size. The filter is the harm gate
  (real person/platform harmed), not the dollar figure.
- **Fee stakes:** Sherlock $250 USDC/submission (refunded if valid;
  dup-refund unclear — check brief), Decred-style DCR deposits —
  surface before the human pays anything.

## Report-format economics

The artifact is an executable interface for two readers: a machine
validator (Hai Agentic Exploitation sandbox, Elastic-style 5-min Docker
runner, Bugcrowd's text-only triage LLM) and a human with a 5–10 minute
repro budget (3s title scan, 15s impact, 30s raw-request check).

- **Text-first PoC, always.** Video-only reports = automatic N/A on
  HackerOne (−5 rep). Bugcrowd's triage AI cannot see images/video at
  all. Attach 3–5 redacted screenshots as *supplement*, never payload.
  "Sheet of paper" test: printable plaintext must carry the whole bug.
- **Title ≤140 chars, three tokens:** `[class] + [exact endpoint] +
  [concrete impact]` — it's the dedupe/severity index the triager hits
  first. `IDOR on GET /api/v2/invoices/{id} leaks cross-tenant PII`.
- **300–800 words**, zero LLM-padding; atomic numbered steps (one action
  each, zero implicit browser state, verified twice from clean session);
  Expected-vs-Actual contrast; strictly separate executed / observed /
  inferred.
- **Copy-paste executable PoC:** raw HTTP pairs in fenced blocks +
  single-command curl/python/HTML. Must run in <5 min (Elastic-style
  sandboxes hard-timeout at 5:00). Ready-to-run HTML CSRF PoCs measurably
  speed payout. Two researcher-owned accounts for authz bugs.
- **Metric-by-metric severity:** full CVSS vector + one factual sentence
  per metric, or the exact VRT entry on Bugcrowd (elevation argument at
  top). Unargued "Critical" = inflation flag.
- **Pre-flight lint before Bugcrowd** — report bodies are uneditable
  post-submit (corrections live in comments). Strip scanner signatures
  (nuclei/ffuf/Burp-Scanner strings — Brave-class programs reject raw
  tool output); redact cookies/PII/tokens.
- **Platform overlays:** Intigriti auto-append AI-usage disclosure +
  testing IP; H1 needs no video-only; Google wants Debian-runnable PoC.
- **Impact anchoring:** state attacker privilege → action → capability
  → scale in ≤3 sentences at the top; minimal non-destructive proof
  (one own-account record, `/etc/hostname`, `id`) — never bulk data.
- Repeat submissions to one program compound (HSI: avg bounty rises
  monotonically across a researcher's sequential valids on a target) —
  bundle related findings honestly, don't inflate one-by-one.
