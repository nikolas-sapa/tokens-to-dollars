# Cyber Agent Arsenal · 2026-12-02

## The answer

Four upgrade moves for the authorized bug bounty agent stack, none blocked on installs. Read the two-line version in MASTER-BRIEF.md. The decision list there is keyed by trigger and carries exact install commands in the cited notes. Skill installs await one go or no-go from George, gap g10, until then everything reads from local clones in raw/repos/.

All facts as of 2026-12-02. This is a fast-moving space, so re-sweep deltas before acting on anything older than a week.

## Decision tree

1. Auth0 engagement live now? Build t2d-auth-hunter from notes/ops/o2-auth0-oidc-blueprint.md against the existing RoE. Pull nextjs-auth0 issue #2100 into the G0 static queue today. Lead with AUDCONF-01 audience confusion probes.
2. New skills wanted? George decides g10 first. If approved: Claude-Red clone with one frontmatter patch, Agentic-Bug-Hunter at awarexone (301 from shuvonsec), trailofbits web subset, ghostsecurity via marketplace, transilience cherry-picks. Evaluate the official Claude Security plugin v0.13.x first.
3. MCP wiring session? Register PortSwigger mcp-server at 127.0.0.1:9876/mcp, the official ZAP add-on at localhost:8282, semgrep-mcp via uvx, NVD-MCP v0.4.1 via npx, h1-brain via clone plus pip. Follow docs/mcp-integrations.md row rules inside tokens-to-dollars.
4. Engagement going hot? Lima bunker VM per notes/ops/o1-safe-execution-hardening.md. Three-layer scope gate holds through bypass mode. Darwin 27 means -f profile files only.
5. Refactoring subagents? Kernel-first state, commitment governor, blackboard critic per notes/frameworks/f1-agentic-pentest-meta-study.md.

## Key facts snapshot

- Auth0 by Okta Bugcrowd confirmed active, pays $100 to $50k, researcher tenant at *.cic-bug-bounty.auth0app.com, automated scanning hard banned, Burp Intruder allowed at 5 rps or less.
- AUDCONF-01 audience confusion now carries five VERIFIED 2025-2026 citations across hono, obot, better-auth, authlib, aws-api-mcp-server.
- Every aggregator claim failed verification somewhere. aiptx npm packages 404 outright, AgentRank listed dead repos as official, nuclei-mcp top hit was an empty scaffold. Primary sources only.

## Found but out

| item | reason |
|---|---|
| Intigriti MCP, Strobes MCP, Astra MCP, Mitigant MCP | Paid API key required or vendor-gated |
| Claude Approvals beta | Beta channel only |
| Hackerdogs farm approach | Real project but images ~5 months stale, rejected as architecture anyway |
| Zazy whole-plugin install | Two weeks old, solo author, zero independent evidence. Verifier design adopted conceptually |
| Eyadkelleh SecLists skills | Duplicates dorks, git-history and metadata skills already installed |
| pentesting-cyber-mcp and securityfortech hacking-skills | Honest but thin wrappers, stale since early 2026 |
| neptune1212 registry | Stale 18 months |

Full miss-hunt details including November Okta advisory batch CVEs and Claude Code v2.1.328-333 fail-closed hooks live in notes/intel/miss-hunt.md.

## Note index

- plugins/: p1-claude-red · p2-zazy-pentest · p3-awesome-claude-security · p4-skillpacks-set-a · p5-collections-set-b
- mcp/: m1-offensive-mcp-shortlist · m2-registries-architecture
- frameworks/: f1-agentic-pentest-meta-study
- intel/: f2-vulnintel-workflows · checks-w2 · miss-hunt
- ops/: o1-safe-execution-hardening · o2-auth0-oidc-blueprint · o2-gaps-addendum

Reading order and time estimates live in START-HERE.md. Actions live in CHECKLIST.md. Everything cites SOURCES.md.

Vault companion: Projects/Bug Bounty Hunting/2026-12-02 Cyber Arsenal.md
