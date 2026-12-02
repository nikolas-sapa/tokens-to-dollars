# PLAN · Wave 1 · 2026-12-02

One row = one agent. Effort "lower" on find-and-report rows. Analysis rows run at default depth.

| id | group | entity or question | what to find | effort |
|---|---|---|---|---|
| p1 | plugins | SnailSploit/Claude-Red skill library (11.7k stars, cloned in raw/) | install method for Claude Code; category catalog and counts; which skills matter most for web/API bounty work and OAuth/JWT hunting; how skills load on demand; maturity as of 2026-12-02 | lower |
| p2 | plugins | Zazy-Pentest-Plugin-for-Claude (created 2026-11-16) | verify claimed 318 skills, 19 payload libraries, verifier agent, tiered safety; install commands; maturity signals | lower |
| p3 | plugins | jassics/awesome-claude-security marketplace (45 plugins) | bucket taxonomy; pentester role bundle contents; llm-security / GenAI suite; MCP-dependent plugin list; install commands; activity recency | lower |
| p4 | plugins | Skill packs verdict set A: securityfortech/hacking-skills, shuvonsec/claude-bug-bounty, trailofbits/skills, mukul975/Anthropic-Cybersecurity-Skills | what each contains; install method; overlap vs Claude-Red/Zazy/jassics; verdict per pack INSTALL/LATER/SKIP with reason | lower |
| p5 | plugins | Collections verdict set B: transilienceai/communitytools, Eyadkelleh/awesome-skills-security, akashrpatil CyberSkills Elite 191, 1ikeadragon/awesome-offsec-claude, ghostsecurity/skills, nemesis-auditor | quality vs bloat tradeoff; which add value beyond set A picks; repo size vs context cost warnings from zhuyansen grading; rank additions | lower |
| m1 | mcp | Offensive MCP servers ranked shortlist | PortSwigger official Burp mcp-server vs N0el4kLs/BurpMCP; nmap options (imjdl vs daedalus vs archived phialsbasement); nuclei MCPs compared + plain CLI alternative; Metasploit (GH05TCREW/MetasploitMCP, pymetasploit3); sqlmap; ZAP MCP; Hashcat MCP; BloodHound MCP AI; Mythic MCP by xpn. For each: repo URL, stars/activity as of date, tool surface exposed, runtime requirements, config wiring shape, verdict USE/MONITOR/SKIP; flag any server that shells out unsafely | default |
| m2 | mcp | Big registries and architecture review | hackerdogs hd-mcpservers-docker (400 containerized), aiptx npm monorepo @mcp-security/*, pentesting-cyber-mcp 50 servers, schwarztim SSH-to-Kali pattern, neptune1212 project. Question: best architecture to run an offensive toolchain safely from this macOS host: bare local binaries via shell, per-tool MCP wrappers, or a containerized MCP farm. Recommendation ranked with tradeoff table | default |
| f1 | frameworks | Agentic pentest framework meta-study | CAI, PentAGI, HackingBuddyGPT, PentestGPT current status and evidence-backed results as of Dec 2026; portable patterns for our own subagent workflows; benchmark limitations and realistic expectations | default |
| f2 | intel | Vuln intel and research workflow integrations | NVD/NIST feeds, OSV, ExploitDB access paths, HackerOne program/disclosure helpers, CISA KEV tooling, nuclei templates repo freshness strategy; recommendation between lean curl/jq scripts inside the harness versus heavyweight MCP installs | lower |
| o1 | ops | Safe execution and harness hardening | sandboxing options on macOS (Docker per-tool wrappers, Kali VM, sandbox profiles); credential hygiene during engagements; rate limit and scope-gate enforcement patterns; prompt injection hardening when ingesting hostile web content; settings.json permission allowlist shapes for recon CLIs | default |
| o2 | ops | Auth0/OIDC tailoring | jwt_tool status, OAuth/OIDC testing tools worth installing, public documented Auth0/OIDC vulnerability classes with sources, disclosure research workflow against HackerOne public disclosed reports, concrete subagent skeleton blueprint for Auth0 token hunting that can be coded directly next session | default |

## Shared constraints for every agent
- Read raw material first from RUN_DIR/raw/. Do not re-fetch what is already cloned or dumped.
- Prefer Exa MCP search first, Parallel search second, cross-check key facts on both engines.
- Today is 2026-12-02. Every table row carries "as of" where anything moves.
- Vendor-published sources flagged as such.
- Authorized security context only.
- Notes follow the template in the brief. Plain prose. No em dashes. No banned filler words.

## Wave 2 preview
Gap agents from GAPS.md, check agents on claims the ranking rests on, one miss-hunt agent running broad queries both engines, and one delta agent if Wave 1 surfaces pre-Dec movement that matters.
