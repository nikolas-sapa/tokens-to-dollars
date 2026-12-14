---
title: "Claude Red Skill Library"
type: research
group: plugins
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Claude Red
Researched 2026-12-02 · Sources inline

## Bottom line
claude-red is the strongest install candidate for George's bug bounty harness. It is a pure-knowledge library of 78 to 79 SKILL.md files across 23 categories, MIT licensed, actively shipped (last push 2026-11-17), and its web, api and auth categories map directly onto Auth0-style OAuth/JWT targets. Auth coverage is thin on OIDC specifically today, with SAML/OIDC skills listed for roadmap Phase 6. Depth is real methodology in the top categories, not just bullet lists.

## Findings

### 1. Install method (no plugin marketplace)
No `/plugin marketplace add` command exists. The README offers three paths VERIFIED (quoted from README.md, Quickstart section):

Claude Skills System (Recommended):
```bash
git clone https://github.com/SnailSploit/claude-red ~/.claude/skills/claude-red
```
"Claude auto-loads matching skills based on conversational triggers (e.g., mentioning SQL injection loads `offensive-sqli`)."

Single category:
```bash
git clone --filter=blob:none --sparse https://github.com/SnailSploit/claude-red
cd claude-red && git sparse-checkout set Skills/web Skills/active-directory
```

Claude Code direct injection:
```bash
cat Skills/web/offensive-sqli/SKILL.md | claude --system-file -
cat Skills/active-directory/**/SKILL.md | claude --system-file -
```

An `install.sh` script also ships in the repo root, supporting `--target ~/.claude/skills`, `--category web`, and interactive mode VERIFIED. In Claude Code, cloning into `~/.claude/skills` makes each SKILL.md load through the normal personal-skills path; no marketplace needed.

### 2. Catalog and counts
README badge says 78 skills / 23 categories VERIFIED. A raw `find -name SKILL.md` in the local clone counts 79, a one-file discrepancy worth remembering when tallying UNVERIFIED cause. Counts per category from the README table:

| Category | Skills | Relevance to t2d bounty |
|---|---:|---|
| Web Application | 16 | Core |
| Auth & Identity | 2 | Core |
| API Security | 2 | Core |
| Reconnaissance | 2 | Useful |
| Cryptography | 2 | Useful |
| AI Security | 1 | Maybe |
| Utility | 2 | Reporting/triage |
| Wireless | 14 | Skip |
| Infrastructure/Red Team | 7 | Mostly skip |
| Exploit Dev | 6 | Skip |
| Fuzzing | 4 | Skip |
| Post-exploitation | 3 | Skip |
| AD, Cloud, Mobile, IoT, Network, Forensics, Privesc, Container, CI/CD, Supply Chain, Social Eng | 1 to 2 each | Situational |

Web directory listing confirmed locally: sqli, xss, ssrf, ssti, xxe, idor, file-upload, rce, deserialization, race-condition, request-smuggling, open-redirect, parameter-pollution, graphql, waf-bypass, business-logic VERIFIED.

### 3. What matters for web/API bounty and OAuth/JWT hunting
Highest-value directories for tokens-to-dollars (local paths under `Skills/`) VERIFIED:
- `Skills/auth/offensive-jwt` (280 lines) and `Skills/auth/offensive-oauth` (369 lines)
- `Skills/api/offensive-api-security` (504 lines) and `Skills/api/offensive-api-abuse` (499 lines)
- `Skills/web/offensive-idor` (611 lines), `offensive-sqli` (370 lines), plus graphql, business-logic, request-smuggling, parameter-pollution

Depth judgment after reading three bodies honestly. `offensive-jwt` is more than a bare checklist but less than full tradecraft. It carries a misconfiguration quick-reference, an algorithm table, an ordered Hunt section, a vulnerability tree (alg:none, RS256 to HS256 confusion, kid/jku/x5u header injection, JWKS cache poisoning, JWS/JWE confusion, weak-secret cracking), tool pointers such as ticarpi jwt_tool, and cites sources like Team82's 2022 SQL/JSON WAF research in sibling files. It tells Claude what to try and in what order, not how to chain evidence into a report. `offensive-oauth` covers authorization code interception, redirect_uri bypass, state abuse, PKCE bypass, token leakage via Referer, scope escalation. For Auth0 hunting that pair plus open-redirect and idor cover most of the realistic finding classes. One structural smell found locally: `offensive-oauth/SKILL.md` has two YAML frontmatter blocks back to back at the top of the file, which suggests machine generation and could confuse some parsers UNVERIFIED impact.

Gap. There is no dedicated OIDC or SAML skill today. README roadmap Phase 6 lists "Web Advanced — proto pollution, SAML, OIDC, WebSocket, SSI/ESI" as planned, +10 skills, so identity coverage should broaden, timing unknown VERIFIED-planned.

### 4. Loading model and context cost
Each SKILL.md declares name and description in frontmatter. Only the description enters context up front; the body loads when conversation triggers match, per the README line "Skills load on demand based on conversational triggers — you don't pay context for skills you aren't using" VERIFIED-quote. With 79 descriptions resident that metadata overhead is modest, maybe 2k tokens for all of them, while the biggest single body (idor, 611 lines) lands only when invoked. For a bounty harness this favors installing all four relevant categories rather than cherry-picking single files. Caveat. Trigger matching is based on descriptions, so a skill only fires when the target description actually names the attack surface, and pointing explicitly at "the IDOR skill" style prompting is the reliable way UNVERIFIED-mechanism.

### 5. Maturity signals as of 2026-12-02
- Stars about 11.8k with roughly +64/day over the last 30 days VERIFIED (GitHub API via Parallel fetched live 2026-12-02: stargazers_count 11810). Third-party trackers gitdiscover.org and gittrend.io agree within normal lag.
- Forks 1659, open issues 45 including PRs, watchers 84, created 2026-03-04 VERIFIED (GitHub API).
- Last push 2026-11-17, commit "Merge pull request #67 ... add-missing-skill-frontmatter" VERIFIED (local clone git log).
- License MIT VERIFIED (LICENSE file and API license field).
- Site snailsploit.com/claude-red exists and self-describes the project, credits "Sahar Shlichove — the offensive checklist collection many of these skills are based on". Treat its numbers as vendor-published since SnailSploit owns both VENDOR-PUBLISHED.
- CHANGELOG.md tracks unreleased fixes including JWT critical-header validation corrections and SQL/JSON WAF example attribution fixes, meaning external review is catching errors and they get fixed VERIFIED-local.
- Trending sustained: gittrend.io reports 125 days on trending lists since June 2026 VENDOR-PUBLISHED-tracker.

### 6. Risks
- Quality variance across 23 categories is the main risk. Web/api/auth skills run 280 to 600 lines and show review polish, while several one-skill categories look thinner by design. The active bounty path only touches the deep rows.
- Maintenance cadence is healthy but young: repo is nine months old and commits total around 54, concentrated in waves. The v0.3.0 release date given as "30 Aug" suggests releases were made in 2026 although exact dates need checking against the releases page UNVERIFIED-date-year.
- The double-frontmatter defect in offensive-oauth indicates generated content; expect occasional formatting bugs, some fixed via PR #67 itself adding missing frontmatter.
- Star velocity partly reflects trending exposure, which can decay. Content quality does not depend on stars, so judge category-by-category before relying.
- Shallow clone caveat: my local clone shows a single squashed commit so history must be trusted from GitHub signals for anything older than mid-November 2026.

## What to do with it
Install selectively into the bounty harness. Sparse checkout keeps wireless and exploit-dev out:

```bash
git clone --filter=blob:none --sparse https://github.com/SnailSploit/Claude-Red claude-red
cd claude-red && git sparse-checkout set Skills/web Skills/auth Skills/api Skills/recon
./install.sh --target ~/.claude/skills --category web   # or copy Skills manually
cp -r Skills/{web,auth,api,recon}/* ~/.claude/skills/
```

For a single-session hunt without permanent install:
```bash
cat Skills/auth/offensive-jwt/SKILL.md Skills/auth/offensive-oauth/SKILL.md | claude --system-file -
```
Watch README roadmap Phase 6 for SAML/OIDC additions and re-check monthly.

## Gaps and confidence
- No OIDC or SAML skill yet; Identity Provider-specific testing beyond generic OAuth depends on Phase 6 shipping. Medium confidence it arrives soon.
- Exact commit history depth and issue composition unverified from the shallow clone; relied on GitHub API current data instead.
- Double-frontmatter issue may be harmless but should be tested once installed.
- Overall confidence high. Install method, catalog, auth/web/api skill depth and maturity signals are all verified directly against the local clone and the GitHub API same-day.

## Sources
- https://github.com/SnailSploit/Claude-Red · 2026-12-02 · primary (repo, README, cloned locally)
- https://api.github.com/repos/Snailsploit/Claude-Red · 2026-12-02 · primary (stars 11810, forks 1659, issues 45, pushed 2026-11-17)
- https://snailsploit.com/claude-red · 2026-12-02 · vendor-published (project site, credits Shlichove checklists)
- https://gittrend.io/repo/SnailSploit/Claude-Red · retrieved 2026-12-02 · third-party tracker (star momentum)
- https://github.com/SnailSploit/Claude-Red/blob/main/CHANGELOG.md · 2026-12-02 · primary (unreleased fix log)
