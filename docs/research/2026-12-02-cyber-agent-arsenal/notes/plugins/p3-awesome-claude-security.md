---
title: "Awesome Claude Security Marketplace"
type: research
group: plugins
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Awesome Claude Security
Researched 2026-12-02 · Sources inline

## Bottom line

A real, working Claude Code plugin marketplace (`.claude-plugin/marketplace.json` in the repo, so `/plugin marketplace add jassics/awesome-claude-security` works today) with 45 installable plugins and 110 skills covering offensive, defensive, GenAI security, AI safety, GRC and executive work. Everything is à la carte: single plugin, role bundle, or domain suite. Value for George's bug bounty workflow is concentrated in a handful of plugins (`api-security`, `web-app-security`, `llm-security`, `vulnerability-management`, `threat-modeling`); the rest ranges from useful to noise given his existing useosint and secrets-hunting skill family.

## Findings

**1. Install commands, verbatim from README and docs/INSTALL.md**

```
/plugin marketplace add jassics/awesome-claude-security
/plugin install llm-security@awesome-claude-security
```

Also supported: local clone path add, `/plugin marketplace update awesome-claude-security` to refresh, interactive `/plugin` Discover tab. Bundles auto-install dependencies; after uninstalling a bundle, `claude plugin prune` removes the extras. Scope and ethics statement is explicit: "for **authorized** security testing" with role agents confirming rules of engagement before acting.

**2. Bucket taxonomy (45 plugins total)**

- Core (4): `security-diagramming`, `security-reporting`, `security-integrations`, `security-knowledge`
- Domain (17): `threat-modeling`, `web-app-security`, `api-security`, `mobile-security`, `sast-sca`, `secure-coding`, `cloud-security`, `k8s-security`, `infrastructure-security`, `detection-engineering`, `dfir`, `threat-intelligence`, `network-security`, `osint`, `vulnerability-management`, `supply-chain-security`, `claude-config-security`
- GenAI security (5): `llm-security`, `rag-security`, `agentic-ai-security`, `multimodal-security`, `mlops-security`
- AI safety (1): `ai-safety`
- Role (11): `pentester`, `red-team`, `blue-team`, `soc-siem`, `security-analyst`, `security-architect`, `security-engineer`, `ai-safety-engineer`, `responsible-ai-officer`, `grc`, `developer`
- Executive (2): `ciso-toolkit`, `cto-security`
- Suites (5, one-shot installs): `genai-suite`, `appsec-suite`, `cloud-suite`, `blueops-suite`, `ai-safety-suite`

Note: the marketplace.json adds a `suite` category beyond the README's four buckets. The README says "four buckets" but ships seven; the clone's catalog version metadata says 0.2.0 while the README badge says stable v1.1.0 — minor internal inconsistency.

**3. Pentester bundle**

`/plugin install pentester@awesome-claude-security` auto-pulls `osint`, `web-app-security`, `network-security`, `threat-modeling`, plus `security-reporting` and `security-diagramming`. Recommended additions per RECIPES.md: `vulnerability-management` and `security-integrations`. Contents:
- `pentester` itself contributes one agent (`pentester.md`) and one skill (`recon`) plus the one-shot command `/pentester:engagement <target + rules of engagement>`.
- The web pentest recipe chain: `/pentester:recon` → `/osint:osint-footprinting` + `/osint:exposure-discovery` → `/threat-modeling:stride` → `/web-app-security:owasp-web-top10`, then targeted `/web-app-security:access-control-test` and `/web-app-security:injection-test` → `/vulnerability-management:vulnerability-prioritization` (CVSS + EPSS + KEV + exposure) → `/security-reporting:pentest-report` + `/security-diagramming:attack-tree`.

**4. GenAI suite / llm-security for Vercel-hosted AI features**

`genai-suite` = `llm-security` + `rag-security` + `agentic-ai-security` + `multimodal-security` + `mlops-security`. `llm-security` has three skills: `ai-threat-model` (LLM/RAG/agent trust boundaries), `owasp-llm-top10` (walks each OWASP LLM Top 10 category from a reference pack), `prompt-injection-test` (direct and indirect injection). Recipe 5 ("Secure a GenAI feature") chains these across the full stack and maps results to the OWASP LLM Top 10 including LLM06 Excessive Agency. Directly applicable to testing AI features he builds on Vercel: `agentic-ai-security` adds tool-permission audit and autonomy-boundary testing, `rag-security` covers retrieval poisoning and vector-store isolation.

**5. Other documented recipe chains**

Seven recipes in docs/RECIPES.md: web pentest, incident response (soc-siem triage → analyst investigation → CTI enrichment → dfir forensic triage and IR → detection-rule development → exec summary), vuln triage from scan export (Nessus/Qualys/Trivy normalize/dedupe → CVSS+EPSS+KEV prioritization → SLA tracking → Jira publishing), design review (`/security-architect:design-review`), secure a GenAI feature, supply-chain hardening, GRC gap assessment. Each lists install set, numbered skill chain, deliverable.

**6. MCP-dependent plugins**

Skills requiring or heavily using external MCP servers: `security-integrations` (Atlassian MCP for Jira/Confluence, Google Drive MCP) and `security-diagramming`'s architecture-diagram skill. Others reference MCP as an audit target rather than a dependency: `agentic-ai-security` (`mcp-security-review`, `tool-permission-audit` review MCP configs, no external server needed) and `claude-config-security` (scans your own MCP wiring via the `agentscanner` pip CLI). Conflict flags: the Jira/Confluence skills need Atlassian MCP wired before they do anything; `agentscanner` needs a pip install.

**7. Maturity signals (as of 2026-12-02)**

GitHub: created 2026-05-30, ~12 stars, 1 fork, 0 open issues, GPL-3.0, single dominant contributor (jassics, ~60 contributions). Clone's latest commit dated 2026-08-07. README declares stable v1.1.0, 45 plugins / 110 skills shipped, with docs site at jassics.github.io/awesome-claude-security and CI workflows (pages.yml, validate.yml) validating the catalog. Honest read: young, essentially single-author, small community (12 stars), but structured unusually well (schema-valid marketplace.json, templates, authoring guide, contribution process, ethics scope).

**8. Bloat check vs existing harness**

Already covered by his setup, skip these: `osint` (useosint family already does exposure mapping, subdomain discovery, dorks, leaks better and deeper), secrets hunting inside `secure-coding` (he has secrets-in-git-history and secrets-in-file-metadata), static review basics (built-in code-review/security-review). Recommended individual installs (5):
1. `api-security` — OWASP API Top 10 plus BOLA/BFLA object/function authorization testing, his exact Auth0/OIDC attack surface; nothing similar in his stack.
2. `web-app-security` — access-control-test and injection-test skills give targeted IDOR/BAC methodology the built-in tools lack.
3. `llm-security` — professional value for testing AI features he ships to clients.
4. `vulnerability-management` — CVSS+EPSS+CISA KEV prioritization turns raw bug findings into ranked reports for clients.
5. `security-knowledge` — ATT&CK/OWASP/CWE reference packs make findings map cleanly to client-facing frameworks.

Conditional sixth+: `pentester` bundle only if he wants the one-shot engagement command structure; it pulls osint which duplicates his stack.

## What to do with it

Add the marketplace (one-time, reversible) and install just `api-security`, `web-app-security`, `llm-security`, `vulnerability-management`, `security-knowledge`. Skip the pentester role bundle since its biggest pull (osint) is already outclassed in his harness. For client-facing reports on found bugs, test whether `security-reporting`'s finding/pentest-report format beats what he uses now before committing to it.

## Gaps and confidence

Stars/contributor counts come from Exa search snippets of GitHub pages, cross-checkable but not exhaustively verified; everything else read directly from the clone at raw/repos/awesome-claude-security (catalog, README, INSTALL, RECIPES, SKILL.md files). Not yet tested hands-on: whether bundles resolve dependencies cleanly under current Claude Code versions, and actual skill quality when executed (prompt-only skills; effectiveness unproven until exercised against a real target like his t2d Auth0 program). Release-version inconsistency between README badge (v1.1.0) and catalog metadata (0.2.0) noted; unresolved which governs updates. Confidence: high on facts, medium on ranking recommendations.

## Sources

- Local clone: raw/repos/awesome-claude-security (.claude-plugin/marketplace.json, README.md, docs/INSTALL.md, docs/RECIPES.md, plugin SKILL.md files)
- github.com/jassics/awesome-claude-security (via Exa, 2026-12-02)
- jassics.github.io/awesome-claude-security (docs site)
