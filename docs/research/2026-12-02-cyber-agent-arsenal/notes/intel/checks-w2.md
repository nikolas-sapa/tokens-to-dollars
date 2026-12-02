---
title: "Wave 2 Gap Checks"
type: research
group: intel
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Wave 2 Checks

All live checks run on 2026-12-02 via the GitHub REST API, public repo READMEs and web search.

## g1 shuvonsec/claude-bug-bounty vs awarexone/Agentic-Bug-Hunter

- `shuvonsec/claude-bug-bounty` now returns HTTP 301 Moved Permanently from the GitHub API and redirects to repository id 1175748759, which resolves to `awarexone/Agentic-Bug-Hunter`.
- Canonical today: **awarexone/Agentic-Bug-Hunter**. Stars 6140, forks 1127, last push 2026-11-29.
- Verdict: any install scripts or clone commands should point at the new owner name; old URLs still work via redirect but should not be baked into configs.

## g2 PatrikFehrenbach/h1-brain canonical source

- `PatrikFehrenbach/h1-brain`: 363 stars, 51 forks, last push 2026-11-20. Clearly canonical.
- Same-name lookalikes are far behind: genetic-shopping832/h1-brain (2 stars, pushed 2026-10-13), simomistralii/h1-brain (0 stars). Others matching the search term are unrelated projects.
- Install source per its own README:

```
git clone https://github.com/PatrikFehrenbach/h1-brain.git
pip install -r requirements.txt
```

It is a Python helper cloned from source, not an npx/uvx package, so there is no registry alias to confuse with a fork.

## g3 cyanheads/nist-nvd-mcp-server

- Exists. 2 stars, 1 fork, Apache-2.0, last push 2026-11-16.
- Latest release v0.4.1 ("CNA affected products, KEV windows, audit filters, call deadline"), published 2026-11-16.
- npx one-liner confirmed in the repo README:

```json
"command": "npx",
"args": ["-y", "@cyanheads/nist-nvd-mcp-server@latest"]
```

with env vars `MCP_TRANSPORT_TYPE=stdio`, `MCP_LOG_LEVEL=info`, `NVD_API_KEY=your-api-key`. Docker and Claude Desktop .mcpb installs are also offered.

## g4 Local skill inventory vs proposed additions

Checked `~/.claude/skills` (~100 entries), `~/.claude-cool/skills` (~110 entries, largely overlapping) and tokens-to-dollars. Note: `/Users/apostolakis/projects/Personal/tokens-to-dollars/.claude/skills` does not exist; that repo keeps skills at repo-root `skills/` with seven entries: coverage-ledger, dedupe-check, injection-defense, orchestrator, safety-gates, scope-parser, token-ledger. Since t2d's install.sh trash-replaces same-name skill dirs silently, any clash is real.

Diff against proposed additions:

- Claude-Red ~78 skills: leaf names all carry the `offensive-` prefix (offensive-api-security, offensive-sqli, offensive-idor and so on). Zero collisions anywhere, including inside t2d's `skills/`.
- shuvonsec/awarexone pack skills (bb-methodology, triage-validation, graphql-audit, jsmax is absent here, web2-recon, security-arsenal, 22 dirs total plus root SKILL.md): zero collisions. Closest miss conceptually is its root orchestrator role versus t2d's `orchestrator` skill dir, but no directory shares a name.
- trailofbits/skills web/API subset (vulnerability-triage-brocards, audit-context-building, fp-check, differential-review, supply-chain-risk-auditor): zero collisions.
- transilienceai cherry-picks (api-security, authentication, injection, server-side, hackerone, authenticated-session-acquisition, attack-path-stitcher, risk-prioritiser): zero collisions in skill directories.
- ghostsecurity/skills and jassics plugins (api-security, web-app-security, llm-security, vulnerability-management, security-knowledge): these install as Claude Code plugins under their own plugin namespace, not into `.claude/skills`, so they cannot collide at directory level. The jassics plugin name api-security overlaps the proposed transilienceai skill directory of the same name only in prose, not on disk.
- Existing seo-* , sales and osint families in both global dirs have no overlap with any security pack.

Verdict: no real name collisions found; safe to proceed. Only watch item is install method: keep plugin-based installs (ghost, jassics) out of `.claude/skills` tree copies.

## g8 Darwin 27.x to macOS marketing version

- Darwin 27 maps to **macOS 27 Golden Gate**. Confirmed by multiple primary observations, best citation is wazuh PR https://github.com/wazuh/wazuh/pull/40539 and issue #36970, which record on macOS 27.0.1 hosts: `sw_vers` ProductVersion 27.0.1, build 26A434, and `kern.osrelease` / `uname -r` = 27.0.0. The PR text states "macOS 27 (Golden Gate) runs Darwin 27". No macOS release uses Darwin 26 (macOS 26 Tahoe runs Darwin 25).

## g5 Quality pass on o2-auth0-oidc-blueprint.md

Fixes applied by Edit only, facts and citations untouched:

- Rewrote the CrowdStream SDK-accepts sentence, dropping "proving ... matters materially" padding.
- Trimmed the aggregator-tracker tail "triangulating corroborating converging onto consensus truth-speed fast fresh-dated stamped everywhere".
- Rewrote the vuln-diff tradecraft bullet, removing "proven golden recently three-times-over", "testifying visibly publicly regarding productive persistence patience rewarded repeatedly", and the "Likewise equivalently similarly correspondingly" chain.
- XSW-01 cell: removed "recurring repeatedly ... hottest recently" chain and trailing decorative word in probe idea.
- AUDCONF-01 probe cell: replaced rambling candidate-tested branching phrasing.
- ENTCONN-01 probe cell: replaced "here more than anywhere else" filler.
- Report stage: removed "consciously deliberately intentionally" triple.

Everything else held up; the scoping facts, tables and citations needed no work.

## Confidence

g1 high (live API redirect proof). g2 high (API plus repo README). g3 high (API plus quoted README block). g4 high (direct local listing). g8 high (primary sw_vers/uname evidence in cited issue). g5 done surgically, eight fixes logged above.
