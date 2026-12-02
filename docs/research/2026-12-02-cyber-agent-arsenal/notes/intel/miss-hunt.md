---
title: "Miss Hunt Gap Sweep"
type: research
group: intel
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Miss Hunt Gap Sweep

Broad Exa + Parallel sweep for anything the other notes plausibly missed. Each row checked on at least one engine; high-value rows cross-checked. Nothing here restates Claude-Red, Zazy, shuvonsec, trailofbits, ghostsecurity, Burp mcp-server, ZAP v0.4.0, semgrep-mcp, or nist-nvd-mcp-server.

## NEW findings

| Name | Link | Date | Why it matters | IN / OUT |
|---|---|---|---|---|
| Claude Security plugin v0.13.x (Anthropic official) | github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security | 2026-11-24 to 12-01 | Official multi-agent vuln scan + patch plugin. v0.13 added attack-surface-analysis skill, ci-review skill, threat-model skill, 17 agents, PreToolUse hooks, claude-security CLI, GitHub Action PR review with merge blocking, SARIF triage. Directly relevant to arsenal; PentestBench shows it competitive on planted-vuln recall | IN, highest-value add of the sweep |
| ARTEX-CC | artex-cc.com/blog/introducing-artex-cc | 2026-11-24, v0.7.0 by 11-26 | Go MCP server, state in PostgreSQL, 71 tools in 10 categories, exploration graph (goals/intents/facts/findings), coverage ledger, multi-instance intent leases, works with /loop hands-free pentesting and needs no API key | IN, complements the SQLite-kernel verdict from the framework note |
| CommentLLM engagement scope MCP | commentllm.com/blog/ai-pentesting-mcp-server | 2026-11-27 | Three tools only (engagement_scope, check_target, record_finding). Scope answered where the model cannot argue with it; API-gateway level enforcement sits next to PreToolUse hook gates | IN, interesting but requires CommentLLM account+key |
| Intigriti MCP server | intigriti.com/researchers/blog/bug-bytes/intigriti-bug-bites-242-november-2026 | 2026-11-27 | Live bug bounty program data in the agent, summarize open critical submissions, optional write access under existing permissions | OUT, needs an Intigriti account with active programs |
| Strobes MCP servers (strobes-mcp, strobes-agents-mcp) | strobes.co/blog/strobes-mcp-servers-pentesting/ | Nov 2026, v0.1.0 | GPL-3.0 pair, 35 tools total, launch agentic pentests from Claude Code via ready-made plugins | OUT, platform credits required per agent task |
| Astra MCP | globenewswire.com/news-release/2026/11/18/3406062 | 2026-11-18 | Validator-agent-proven findings delivered as fix prompts into Claude Code / Copilot | OUT, commercial Astra Pentest subscription |
| Mitigant MCP Server | mitigant.io/en/blog/feature-release-introducing-the-mitigant-mcp-server | 2026-10-31 | Cloud control-plane attack emulation with safety, cleanup, ATT&CK-mapped catalog | OUT, Mitigant CAE paid product |
| Claude Code v2.1.328-333 harness changes | code.claude.com docs + getusage.app/blog/updates/claude-code/2-1-332 | 2026-11-19 to 11-30 | `onFailure: block` for mcp_tool hooks = fail-closed hooks under bypassPermissions, directly strengthens PreToolUse gate design. New PreSkillShellCommand hook refuses inline shell commands as skills load. MCP servers can serve skills as `server:skill` beta | IN, updates harness-hardening note |
| Claude Approvals beta + `/ship` policy review | infoq.com/news/2026/11/anthropic-claude-ship/ | 2026-11-28 | `.claude/approvals.yml` policy verdicts (approves/comments/blocks) on PRs, observe mode recommended first, usage billed on tokens | OUT, Team/Enterprise GitHub-connected setup, not solo CLI yet |
| NetSPI+Synack 2027 Vision Report | netspi.com/newsroom/press-release/2027-vision-report-combination-of-ai-agents-and-human-experts-delivers-strongest-pentest-results | 2026-11-19 | Best single benchmark yet on agents vs humans: 22 agent configs vs 425 human assessments. Humans lead open-source agent setups by 23 points on average; best model + optimal harness hit 44% vs 49% entry-pentester baseline; expert+agent found all 26 issue types alone-could-not | IN, key evidence row for framework verdicts |
| PentestBench (OpenHack) | openhack.com/blog/introducing-pentestbench | 2026-11-17 | 17 apps, 761 planted vulns, published leaderboard F1: OpenHack harness 43.2%, Claude Code /security-review Opus 5.5 35.5%, Claude Security ~35%, Semgrep CE security-audit 4.7%. Free reproducible eval for our own stack | IN |
| cuon autonomous pentest lab comparison (part 1) | note.com/cuon/n/nbd0386cd3ed0 | 2026-11-09 | 10 platforms, 11 configs, 165 runs measuring attack power AND stop/scope controls incl WAF detection conditions. Juice Shop tasks: median 4 to 21 solved per config, top-tier cost $0.08/task. Names scope-holding gaps that Western coverage skipped | IN |
| Arnica vs ARTEX + Sybil vs ARTEX/Cairn/PentAGI benchmarks | arnica.io/blog/arnica-agentic-pentest-vs-artex-benchmark (11-30), runsybil.com/blog/sybil-vs-open-source-finding-what-artex-cairn-and-pentagi-miss (11-24) | 2026-11-24 to 11-30 | Vendor-run but methodology is stated openly (third-party human triage, sandboxed builds). Arnica 87% vs ARTEX 40% high/critical TP at $2.20/run; Sybil reached 3.3x ARTEX known-vuln coverage | IN with vendor caveat, both vendor-published |
| Microsoft Threat Intel on ARTEX abuse (Storm-0940) | microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/ | 2026-11-25 | Threat actors abusing ARTEX since July 2026 for recon, credential attacks, web exploitation. Fresh offensive-framework risk citation, use alongside Invariant Labs incident citations | IN |
| Okta/Auth0 November advisory batch | trust.okta.com/security-advisories + support.okta.com/help/s/article/security-advisory-summary-november-2026 | 2026-11-19 | Okta proactively scanning own code with frontier models. Highest-relevance items: CVE-2026-130236 Auth0 Authorization Extension CVSS 8.5 improper auth on admin endpoints when access-control rule undeployed (credit nykros); CVE-2026-126129 backchannel session revocation flaw ASP.NET SDK, CISA scores 7.5 HIGH; CVE-2026-126128 Node.js SDK path traversal redirecting management API calls within tenant scopes. Strong new rows for the ten-class catalogue | IN |
| jwt_editor BApp 2.6.2 | portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd | 2026-09-04/07 | Windows line-separator fix in key confusion attack. No jwt_tool release after v2.3.0 (May), nothing missed there | OUT, already current, logged to close the question |

## Assessment

Coverage was strong on plugins, offensive MCP, and Auth0 scoping, confirmed against this sweep's fresh sources. Real gaps found were concentrated in post-coverage events: the official Claude Security plugin's rapid 0.13 rise (biggest one), two neutral agentic pentest benchmarks published mid-to-late November that back the multi-composition critic patterns, harness fail-closed hook evolution, and Okta's 2026-11-19 advisory batch which supplies concrete additions to the Auth0 target catalogue.
