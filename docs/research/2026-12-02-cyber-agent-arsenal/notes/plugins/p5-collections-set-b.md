---
title: "Collections Set B Verdict"
type: research
group: plugins
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Collections Set B

Researched 2026-12-02 · Sources inline

## Bottom line

Two installs, one pattern to copy, three passes. Install transilienceai/communitytools (most mature real skill engine, best bug bounty fit) and ghostsecurity/skills (small, pro-grade AppSec pipeline with real binaries). Copy the specialist pipeline split from 1ikeadragon/awesome-offsec-claude into George's own hunting setup rather than installing it. Skip Eyadkelleh (no license), CyberSkills Elite (zombie-skill bomb), and nemesis-auditor (overlaps Claude Code's built-in /security-review, dormant).

## Findings

### 1. transilienceai/communitytools — INSTALL

- Contents today (as of 2026-12-02): README claims were inflated in the pitch. The repo itself says 26 skills + 3 tool integrations + coordinator/executor/validator agent roles across ~45 skill dirs (`api-security`, `authentication`, `injection`, `server-side`, `hackerone`, `authenticated-session-acquisition`, `attack-path-stitcher`, `risk-prioritiser`, plus AI threat, DFIR, blockchain). Not 35+ agents, and no verifiable 264-lab walkthrough count; the curriculum claim traces to a March 2026 paper describing 104/104 on an internal CTF benchmark loop. Treat the benchmark as vendor-published.
- Install: git clone, skills symlinked into `.claude/skills/` per project. Fully cherry-pickable since every skill is its own markdown dir; copy only what fits (api-security, authentication, injection, server-side, hackerone, authenticated-session-acquisition).
- Maturity: 640 stars, 89 forks, 142 commits, MIT, created 2025-11-21, last push 2026-07-29 (cross-checked GitHub API via Exa and Parallel; modularpress.es ranks it #37 security collection at 633 stars late Nov). Active-ish but not fast moving.
- Fit: strongest of the set for authorized web/API bounty work. Authenticated session acquisition and OWASP LLM Top 10 coverage fit Auth0/OIDC targets well; Next.js/Vercel app testing is implied through the web/API skills but nothing is Vercel-specific.
- Bulk risk: low at install time (26 entries is scannable) but it ships a lot of dead weight for George's scope (blockchain, DFIR, PCI, social engineering). Cherry-pick.
- Verdict: INSTALL — real methodology and mature maintenance, pin a commit and copy only the web/API/auth skills.

### 2. Eyadkelleh/awesome-skills-security — SKIP

- Contents today: read from the local clone at raw/repos/awesome-skills-security. Exactly 7 SKILL.md files (security-fuzzing, security-passwords, security-payloads, security-patterns, security-usernames, security-webshells, llm-testing), each 82-228 lines. Spot-read security-payloads: it points to SecLists files rather than embedding payload depth, mostly links plus a handful of EICAR/null-byte items. Very thin; does not contain the XSS/SSTI payload bodies themselves, just curated pointers.
- Install: `npx skills add Eyadkelleh/awesome-skills-security --skill <name> -a claude-code -y`. Selective install works fine. On George's setup note: he uses ~/.claude-cool as profile dir, so verify npx skills writes there and not ~/.claude; confirm with `npx skills list`.
- Maturity: ~414 stars, 74 forks, pushed 2026-06-08 (stale 6 months). The GitHub API shows NO license field (spdx_id null) even though the pack reproduces SecLists' MIT notice inside skills. That blocks any redistribution and lowers trust.
- Fit: wordlists live on disk already via SecLists; pointing an agent at the local clone gives the same value without installing anything. No Auth0/OIDC angle. Checklist-theater flavor: lots of "when to use" boilerplate per tiny payload list.
- Bulk risk: none, it is small.
- Verdict: SKIP — thin SecLists pointers, no license, just keep the local clone path or use plain SecLists.

### 3. akashrpatil/awesome-offensive-security-skills (CyberSkills Elite) — LATER

- Contents today: read from the local clone at raw/repos/awesome-offensive-security-skills. 194 SKILL.md files confirmed (89 bug-hunting incl. deep-dive-labs, 40 penetration-testing, 25 ai-red-teaming, 21 red-teaming, plus small IR/OSINT/recon/malware dirs), 34,727 total lines of SKILL.md text, 5.8MB on disk. Spot-read jwt-forgery-algorithm-confusion: genuinely good frontmatter (MITRE mapping, difficulty, tools) and a phase-by-phase workflow aimed at forging admin JWTs on REST APIs. The best individual skill body of all six candidates. Also has oauth-flow-exploitation and BOLA/BFLA API skills that fit George's targets directly.
- Install: install.sh supports category selects (`--category web`, `--category labs`) which is the right way to cherry-pick (bug-hunting/api-security only). Never `cp -r skills/` wholesale.
- Maturity: only 26 stars and FIVE commits total, Apache-2.0, created 2026-04-22, last push 2026-04-18 per GitHub API — effectively unmaintained since April despite fresh-looking badges. The LEADERBOARD eval-score badge (191/191 passing) is entirely self-run by their own auto_research evaluator.py. Vendor-published quality metric.
- Fit: high per-skill for OAuth/JWT/API logic bugs on Auth0 stacks, but...
- Bulk risk: worst of the set. 194 descriptions get injected per directory mount; Claude Code cannot meaningfully attend to all of them. Installing more than ~10-15 turns this into zombie bloat, exactly the checklist theater George hates.
- Verdict: LATER — harvest maybe five skills (jwt-forgery-algorithm-confusion, oauth-flow-exploitation, broken-object-level-authorization, graphql-batching-attacks, api-rate-limit-bypass-techniques) from the local clone into his t2d-scripts project skills; do not install the pack.

### 4. 1ikeadragon/awesome-offsec-claude — COPY THE PATTERN

- Contents today (GitHub tree): 26 SKILL.md files structured as paired workflow specialists: recon/executors/provers split (advanced_recon, api-exploit-prover, api-test-executor, web-exploit-prover, auth-flow-operator, code-review-recon/code-review-analyst/code-review-verifier, taint-flow-tracer, waf-bypass-agent, finding-verifier, finding-chain-correlator, exploit-writer, javascript-surface-analyzer, crypto-vulnerability-analyst, memory-safety-analyst, binary-analysis-core/-recon/-analyst, threat-model-generator, ai_attacks). Spot-read taint-flow-tracer: this is not a knowledge dump. It defines inputs, a five-step trace method, explicit output contract JSON with verdict field, failure modes, and a quality checklist including Access-Control Audit Rules ("verify policy check occurs on every variant path", "tenant scoping enforced at data query layer") that map straight onto Next.js API routes and BOLA hunting.
- Install: clone, copy the skill dirs wanted. Trivially cherry-pickable, one file each.
- Maturity: weakest signal of the six. 12 stars, 3 commits, created 2026-01-14, last push 2026-03-19. Single author. Unverified license (none found in root listing).
- Fit for bounty: as installed skills, mediocre (unproven author). As architecture, excellent — evidence-gates (prover must prove reachability before reporting) directly fights false positives in HackerOne submissions, and finding-chain-correlator handles chaining single weaknesses into report-worthy impact.
- Bulk risk: minimal if adopting the selective few relevant ones.
- Verdict: COPY THE PATTERN — fork/reimplement finding-verifier + taint-flow-tracer + exploit-writer as George's own verification gate before submitting any bounty report; do not install as-is given maturity.

### 5. ghostsecurity/skills — INSTALL

- Contents today: two plugins, `ghost` (AppSec Skills) and `exo`. Ghost = four deterministic tools (Poltergeist secret scanner, Wraith OSV dependency scanner, Reaper MITM HTTPS proxy, Exorcist SAST covering 102 vulnerability types) composed by seven orchestration skills (ghost-repo-context, ghost-scan-deps, ghost-scan-secrets, ghost-scan-code, ghost-report, ghost-validate, ghost-proxy). Exo not yet examined in detail, appears secondary pending docs review.
- Install: first-class Claude Code plugin marketplace support:
  - `/plugin marketplace add ghostsecurity/skills`
  - `/plugin install ghost@ghost-security`
  Per-plugin selection means very low context cost when idle. Plugins can be enabled/disabled per session.
- Maturity: 447 stars, 27 forks, 30 commits, Apache-2.0, created 2026-02-05, last push 2026-09-28. Most active community contribution base of the set (bgeesiman 21 commits, matslofva 7). Backed by ghostsecurity.ai company team, not solo weekend repo.
- Fit for bounty: this is defensive-side SAST/SCA/validation, not offensive recon/exploit. But ghost-validate (DAST via Reaper proxy against live target) fits triage flow perfectly, and ghost-scan-* runs pre-submission on George's own Next.js apps or client builds before a vulnerability ever reaches production. Best tooling match of the six for verifying findings and for the Vercel-app work he already has.
- Context bloat check: five skills with actual tools backing them is far below bloat threshold. High signal-to-noise, deterministic tools produce hard data, AI adds judgment on top — exactly anti-checklist-theater design philosophy stated explicitly in their README.
- Risk: none significant. Standard supply-chain caution applies (unknown binaries could be audited before heavy use; repo looks clean from public inspection).
- Verdict: INSTALL — professional-grade, actively maintained, right size, right scope, lowest-bloat highest-quality pack here.

### 6. 0xiehnnkta/nemesis-auditor — SKIP

- Contents today: single audit agent (.claude folder) running alternating Feynman Auditor and State Inconsistency Auditor sub-agents in an iterative convergence loop until no new findings (max 6 passes). Language-agnostic.
- Install: `git clone` then `cp -r .claude /path/to/project`. Whole-folder copy only, no partial-install option.
- Maturity: ~250 stars, 66 forks, 3 commits, MIT, created 2026-03-06, last push 2026-03-16 — untouched for nearly 9 months. Solo author.
- Fit: vulnerability discovery overlap with Claude Code's built-in `/security-review` command and the separate `security-reviewer` subagent defined in George's agents.md routing config. Neither reviewer enforces Nemesis's alternating-pass adversarial structure though, so the loop idea itself might be worth stealing someday for critical client contracts where deeper assurance matters beyond routine checks.
- Bulk risk: N/A (single agent, not a pack).
- Verdict: SKIP — novel adversarial-audit pattern worth remembering, but stale repo and fully redundant with existing tooling in George's setup.

## What to do with it

1. Install ghost plugin now: `/plugin marketplace add ghostsecurity/skills` then `/plugin install ghost@ghost-security`. Pin version after verifying ghost-validate works on one Next.js test app.
2. Clone transilienceai/communitytools pinned to latest commit hash, symlink only these skills into t2d-scripts (or Auth0 hunt workspace) `.claude/skills/`: api-security, authentication, injection, server-side, hackerone, authenticated-session-acquisition, attack-path-stitcher, risk-prioritiser.
3. Copy jwt-forgery-algorithm-confusion, oauth-flow-exploitation, broken-object-level-authorization, graphql-batching-attacks, api-rate-limit-bypass-techniques out of the local CyberSkills Elite clone into the same workspace as flattened personal skills, with attribution kept in frontmatter.
4. Fork the taint-flow-tracer and finding-verifier spec style from awesome-offsec-claude into a pre-submission validation gate: no bounty report goes out unless a verifier pass proves reachable sink with attacker control.
5. Leave CyberSkills Elite, Eyadkelleh pack, and nemesis-auditor uninstalled; keep local clones on disk for reference mining.

## Gaps and confidence

- transilienceai skill file counts vs claimed agent count discrepancy unresolved from primary sources; benchmark papers are self-published, medium confidence in depth claim.
- Did not execute any skills end-to-end, so runtime token cost per invocation is estimated from file sizes only, not measured. Low-medium confidence on actual chat-context footprint.
- Exo plugin inside ghostsecurity/skills left unexamined; assumed secondary based on README position. Low confidence there.
- PortSwigger Eval Score badge evaluation methodology for CyberSkills Elite never verified independently; results come from their own unpublished harness. Low confidence.
- Communitytools Kali/Docker environment claims could change per push; pinned commit recommended over tracking main to protect against future drift.
- Nemesis-auditor's convergence criterion is undefined re: how a pass decides "no new findings"; may be prompt-based judgment call, not formal. Unknown effectiveness at scale beyond original case studies.

## Sources

- transilienceai/communitytools GitHub + Hysen Labs analysis page https://hysenlabs.com/projects/transilienceai-communitytools
- Jordan Carlile walkthrough blog post https://blog.readysetgo.website/blog/claude-code-web-security-lab-partner/
- Eyadkelleh/awesome-skills-security local clone + GitHub https://github.com/Eyadkelleh/awesome-skills-security
- akashrpatil/awesome-offensive-security-skills local clone + GitHub https://github.com/akashrpatil/awesome-offensive-security-skills
- 1ikeadragon/awesome-offsec-claude GitHub tree https://github.com/1ikeadragon/awesome-offsec-claude
- ghostsecurity/skills GitHub https://github.com/ghostsecurity/skills
- 0xiehnnkta/nemesis-auditor GitHub https://github.com/0xiehnnkta/nemesis-auditor
- Star/commit/license stats cross-checked via GitHub API pulled through both Exa and Parallel search engines on 2026-12-02; transilience communitytools additionally cross-checked against modularpress.es rankings dated 2026-11-23.
