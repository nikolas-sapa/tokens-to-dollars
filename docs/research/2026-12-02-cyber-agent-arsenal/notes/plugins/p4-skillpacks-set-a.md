---
title: "Skill Packs Set A Verdict"
type: research
group: plugins
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Skill Packs Set A

Researched 2026-12-02 · Sources inline · All repos shallow-cloned locally under `raw/repos/` and spot-read directly.

## Bottom line

Install two active packs: shuvonsec/claude-bug-bounty (the hunting brain) and trailofbits/skills (the audit-grade professional layer, only the plugins that fit web/API work). The other two do not earn a full install. securityfortech/hacking-skills has genuinely good skill bodies but went quiet in March 2026 and overlaps heavily with shuvonsec; keep it as a cherry-pick source. mukul975's 818-skill mega library is impressive but oriented toward blue-team and compliance work, and installing even its offensive slice buries an agent in frontmatter. Cherry-pick four or five named skills from it only when a specific target calls for it.

## Findings

### 1. shuvonsec/claude-bug-bounty — INSTALL

What it contains (as of 2026-12-02): one root orchestrator `SKILL.md` (1,223 lines) plus 25 skills, including some duplicated structure under `web3/`. The core set covers methodology (`bb-methodology`, 398 lines), finding validation (`triage-validation`, 309 lines), GraphQL auditing (`graphql-audit`, 527 lines), JS recon (`jsmax`), client-side reverse engineering, credential attacks, CI/CD security, agentic-app audits, and an omni-killchain skill. Fourteen of these reference auth0/OIDC material across seven separate skill files, which maps directly onto his targets.

Depth judgment: `bb-methodology` is not checklist theater. It teaches a five-phase non-linear loop paired with a thinking framework built around trust-boundary questions, developer-psychology reads ("feature A enforces auth checks, feature B probably doesn't"), naming anomalies (`userId` suddenly becoming `user_id`), and What-If experiments. `triage-validation` works as a validation gate against false positives, which matters most for actually landing reports rather than chasing scanner noise.

Signals it is not filler: the pack ships its own standalone CLI (`bughunter`) with pytest tests, an uninstall path, honest `FAQ.md` and `TERMS.md` files stressing authorized testing only, and real reporting guidance (bug-reporting format writeups for HackerOne/Bugcrowd/Intigriti/Immunefi). This author also builds tooling around the skills rather than just dumping markdown.

Maturity: stars ~5.7k–6.1k (cross-checked via GitHub API at ~6,140 and Exa's cached snapshot showing ~5,766); forks ~1,022–1,126; open issues ~11–20; 30 contributors; MIT licensed; recent commits landing through late November 2026. Worth noting: Exa now resolves the repo URL under the title "awarexone/Agentic-Bug-Hunter," suggesting the project rebranded or moved stewardship while keeping the shuvonsec URL live. Confidence medium-high here since this detail comes from one cached engine snapshot.

Fit for George: strongest match of the four. Built by bug bounty hunters, aimed squarely at authorized web/API hunting including third-party integration checks like missing Stripe/Auth0 webhook signatures, which is exactly where bugs live in Vercel-deployed Next.js apps. One caution: it is a large kit with some redundancy between top-level and nested copies. He should treat it as a toolbox with `bb-methodology` as the entry point, not twenty-five parallel workflows.

### 2. trailofbits/skills — INSTALL

What it contains (as of 2026-02): organized as a Claude Code plugin marketplace (~54 plugins, ~99 SKILL.md files), each plugin wrapping focused skills rather than one flat dump. Beyond the headline C/Rust/smart-contract review tools there are several directly useful pieces: `vulnerability-triage-brocards` applies seven falsifiable brocards to accept/dismiss a candidate finding before deeper analysis; `audit-context-building` scopes codebase understanding function-by-function before bug hunting; `fp-check` forces systematic false-positive verification with mandatory gate reviews; plus Semgrep rule creation, differential-review, supply-chain-risk-auditor, and CodeQL-oriented static analysis plugins.

Depth judgment: real methodology. Spot-read of `vulnerability-triage-brocards` shows it explicitly cites William Woodruff's vulnbrocards.com framework, defines when NOT to use itself, positions itself as a pipeline stage between automated discovery and human review, and requires recording dismiss reasons. This is professional audit discipline turned into reusable checks, which is the best guardrail possible against hallucinated findings.

Maturity: stars ~8,513–8,610 (cross-checked GitHub API vs. Exa snapshot, consistent); forks ~743–747; CC BY-SA 4.0; recent commits landed within days of research date (repo active as of 2026-12-02); maintained by Trail of Bits proper, a respected security firm. Note the license requires attribution and share-alike on derivative works, which matters if he ever redistributes anything built from these skills.

Fit for George: high value but partial overlap in scope. Many plugins target compiled-language and smart-contract work irrelevant to web bug bounty hunting; skip those plugins entirely during install and enable only the triage, context-building, false-positive verification, differential-review, and supply-chain ones. `supply-chain-risk-auditor` is relevant to any program inviting him to probe a public-facing npm/Vercel dependency surface.

### 3. securityfortech/hacking-skills — LATER

What it contains (last commit 2026-03-15): three meta-skills (observe-skill, distill-skill, amend-skill), then technical skills grouped under web/client-side (dom-xss, clickjacking, csrf, cors-misconfig, cspt, open-redirect), web/auth (default credentials, jwt-misconfig, auth-bypass, password-reset-flaws), web/injection (sql-injection, ssrf, xxe, ssti, request smuggling, reflected/stored xss), web/logic (idor-via-introspection, business logic flaws, insecure file upload), web/authz (bola-idor, authz-bypass, mass assignment, path traversal), plus recon/session-fingerprinting skills, mobile skills (mobile-auth-bypass etc.), and cicd attack techniques (pwn-request, self-hosted-runner-poisoning).

Depth judgment: surprisingly good. Each SKILL.md carries structured metadata including OWASP WSTG references, then gives concrete signal lists (e.g., numeric vs UUID IDs in URL paths), step-by-step test methodology, and copy-paste payload examples with ffuf/curl commands. These read as working references from someone who actively tests rather than fills pages.

Maturity: weakest of the four. Only 27 stars, few contributors, repository has sat untouched since mid-March 2026, and no top-level license file exists although individual skill files carry their own MIT declaration. Fine to use personally; would need a check before redistributing.

Fit for George: coverage overlaps nearly 100% with shuvonsec/clаude-bug-bounty (same vulnerability classes, similar methodology sections). What pushes it out of INSTALL isn't quality; it is being stale for nine months behind another installed pack that provides equivalent functionality. Recommended action: revisit if activity resumes or if deeper individual technique sections (like `business-logic-flaws`) prove thinner inside shuvonsec during actual use, then cherry-pick specific skills into a local folder.

### 4. mukul975/Anthropic-Cybersecurity-Skills — LATER (only cherry-picked)

What it contains (pushed_at 2026-08-31): 818 skills at time of clone (README says variously "734+" and "818" depending on section; likely grew over time), spanning cloud security, SOC operations, threat detection, forensics, phishing simulation, compliance frameworks, red-team techniques, and more. Ships robust infrastructure: ATTACK_COVERAGE.md, a machine-readable index.json, six-framework mappings (MITRE ATT&CK, NIST CSF 2.0, ATLAS, D3FEND, NIST AI RMF, F3), and Python tooling for linting, collision detection, and schema validation. Apache 2.0 licensed.

Depth judgment: variable, leaning reference-material over hunting-methodology. Example spot-read, `exploiting-broken-function-level-authorization`: well-defined when-to-use conditions, explicit authorized-use requirement, sensible prerequisites (multi-privilege test accounts, OpenAPI docs, Burp Pro), MITRE ATT&CK tags. At 379 lines it reads closer to a curated study reference than an in-the-field playbook. Total content across all skills runs roughly 210k lines; averaging ~257 lines per skill across 818 skills means a lot of breadth-first mapping with fewer deep hands-on playbooks compared to dedicated packs.

Maturity: highest star count of the four (~36,909–37,054 cross-checked, consistent), ~4,500 forks, substantial contributor list. But last push landed end of August 2026, meaning several months without commits.

Fit for George: modest direct fit. This library skews heavily toward defensive ops, incident response, cloud governance, fraud detection, and enterprise compliance. Its offensive-web share (JWT none-algorithm attacks, rate-limit bypasses, broken function level authorization) covers classes he already gets from shuvonsec. More importantly, installing hundreds of skills wholesale creates the exact problem flagged earlier: agents won't see most of them, they just dilute discoverability and burn token cost loading the skill index.

Recommended approach instead of full install: keep this repo cloned as a searchable shelf. Cherry-pick into a disposable project-local `.claude/skills` directory only what matches the current target, e.g. `performing-jwt-none-algorithm-attack` for testing JWT misconfigurations on OIDC implementations, `performing-api-rate-limiting-bypass`, `exploiting-broken-function-level-authorization`.

## Gaps and confidence

Some numbers rely on a single source and remain unverified:
- Exact current star counts could shift daily; recorded figures were cross-checked across GitHub API and Exa where available, consistent within a few percent (confidence: high).
- Whether the shuvonsec repository renamed/moved to awarexone branding comes from one cached page alone; recommend confirming before relying on it long-term (confidence: medium).
- Depth judgments for mukul975 rest on a handful of sample skills out of 818; expect unevenness not captured here (confidence: medium).
- Security assessment of these repos' own provenance/supply-chain integrity (beyond gross maturity signals) was not performed.

## Sources

* awesome-security-skills README, cloned to `raw/repos/awesome-security-skills/README.md`
* GitHub repositories inspected directly via shallow clone (local paths referenced above)
* GitHub API metadata lookups (stars/forks/licenses/pushed_at) conducted 2026-12-02
* Snapshot data via Exa search corroborating star counts and README claims for trailofbits/skills, shuvonsec/claude-bug-bounty, and mukul975/Anthropic-Cybersecurity-Skills

_No sources besides these public artifacts were consulted._
