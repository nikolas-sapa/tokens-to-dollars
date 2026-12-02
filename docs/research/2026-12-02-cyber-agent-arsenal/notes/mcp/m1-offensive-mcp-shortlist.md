---
title: "Offensive MCP Servers Shortlist"
type: research
group: mcp
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Offensive MCP Server Landscape

Researched 2026-12-02 · Sources inline · All star counts pulled live from the GitHub API on 2026-12-02, not from aggregators

## Bottom line

For a macOS Claude Code harness doing authorized web and API bug bounty work (Auth0/OIDC, Vercel Next.js targets), three MCP wrappers genuinely earn a slot: the **official PortSwigger Burp MCP server extension** (stateful proxy history, Repeater handoff, approvals), the **official Semgrep MCP** (first-party pip package, local stdio mode, zero trust questions), and the **official ZAP MCP Integration add-on** as the optional second scanner, with **dtkmn/mcp-zap-server** as the hardened Docker alternative. Everything else in the offensive pool loses to direct CLI calls the harness already makes through Bash. That includes nearly all nmap, nuclei, ProjectDiscovery, hydra and secrets wrappers, which mostly re-execute the same local binaries through an extra process that widens the attack surface without adding state the agent cannot already hold in files. MetasploitMCP is the one exception worth keeping warm because msfrpcd sessions are exactly where session state beats raw shell, but it only earns an install when exploitation work actually starts.

The architecture question answers itself cleanly. MCP wins when there is live state living in another process (Burp proxy history, Repeater tabs, ZAP scan jobs, meterpreter sessions) or when an interactive handoff matters (Repeater tab creation, Burp approvals gating AI actions). Plain CLI wins for one-shot scans whose output belongs in a file the agent reads back (nmap `-oA`, nuclei `-jsonl`, subfinder, httpx, trufflehog). Wrapper servers that just spawn the same CLI add no capability and their generic command paths recreate what the Bash tool already gives us. Two aggregators were caught publishing wrong repo locations for "official" servers, so every pick below was verified against the GitHub API and vendor pages rather than list blurbs.

## Findings

Activity facts below are snapshots stamped 2026-12-02.

### Web layer (Burp, ZAP)

| Name | Repo | Stars / activity | Tools exposed | Runtime needs | Trust posture | Verdict |
|---|---|---|---|---|---|---|
| PortSwigger mcp-server (official Burp extension) | github.com/PortSwigger/mcp-server | 29★, 8 forks, repo created 2026-11-03, pushed 2026-11-05. BApp Store v1.4.0 updated 06 Nov 2026. Stars are low only because this repo is weeks old; the BApp itself shipped mid-2025 | Send HTTP/1.1 and HTTP/2 requests with security controls; read and regex-filter proxy history (HTTP and WebSocket); create Repeater tabs; send requests to Intruder; generate and poll Collaborator payloads (Pro only); read scanner issues; control intercept, task engine, message editor; Organizer entries; URL/Base64 encode and random strings; read and edit project/user config JSON | Burp running locally with the extension loaded, enabled in its MCP tab. Default listen `http://127.0.0.1:9876`. No Docker, no keys, works on Community and Professional editions | Excellent. First-party vendor code exposing bounded Burp actions, no shell exec. Approval prompts in Burp gate HTTP requests and history reads by default; auto-approve is opt-in. Config-editing tools behind a separate checkbox. Ships its own skill file teaching clients how the tools behave | **USE** |
| ZAP MCP Integration (official ZAP add-on) | in-product add-on, id `mcp`, docs at zaproxy.org/docs/desktop/addons/mcp-integration | v0.4.0 alpha, ZAP Dev Team, marketplace entry last updated 2026-08-26, announced on the ZAP blog 2026-04-02 | ~19 bounded tools including zap_create_context, zap_start/stop/status for spider, AJAX spider and active scan, zap_generate_report, plus thoughtful history reads (zap_get_history_entry_parts returns Length/Offset/Truncated metadata so big responses do not flood agent context). Resources at zap://alerts and zap://history/{id}. Prompts zap_baseline_scan and zap_full_scan | ZAP desktop running locally with the add-on. Server inside ZAP on localhost:8282, Secure Only default true (rejects plain HTTP), auth key required in Authorization header by default | Very good. Official team, explicit security documentation: localhost-only design, CORS wide open by default so external exposure would let a malicious page drive ZAP. Alpha tag kept honest on their side | **USE** while alpha-status, for a ZAP-first scanning flow |
| dtkmn/mcp-zap-server | github.com/dtkmn/mcp-zap-server | 71★, 907 commits, pushed 2026-12-02 (actively developed today), targets ZAP 0.18.0 | Scan tools for crawling, active/passive scanning, API imports, findings and reports; operator controls via API-key or JWT auth, tool scopes, runtime policy bundles, rate limits, audit events; scan tracking with queued starts, status/stop controls, findings baselines | Docker Compose or Helm; experimental unsigned headless Apple Silicon package exists but maintainer-built only | Strongest guardrails of the whole pool. Independent implementation, not ZAP-affiliated, but operator-control features exceed most vendor servers | **USE** as the alternative to the official add-on when Docker isolation or scope policies matter |
| Cyreslab-AI burpsuite-mcp-server | github.com/Cyreslab-AI/burpsuite-mcp-server | 11★, pushed 2026-09-18 | start_scan, scan status, get issues against Burp Pro's local REST API. Known limitation stated up front: REST API exposes no proxy history or site map, so those tools are stubs | Burp Suite **Professional** license with REST API service running, plus BURP_API_URL and BURP_API_KEY | Bounded REST calls, loopback default, decent honesty in the README | **SKIP** for this harness; REST API is Pro-only and the official extension already reads scanner issues on any edition |
| N0el4kLs BurpMCP | github.com/N0el4kLs/BurpMCP | 11★, pushed 2025-04-07, dormant | SQL-like queries over Burp proxy history (request/response fields, methods, status codes) served on port 8889 by a Java extension plus Python bridge | Java 17, Python 3.11, extension loaded in Burp | Bounded read-only idea, but unmaintained for 20 months | **MONITOR**, superseded here by the official extension's regex-filtered history tools |

The brief mentioned "a ZAP MCP by MorDavid". No MorDavid-built ZAP server exists; his awesome-cyber-security-mcp list points third parties at dtkmn/mcp-zap-server instead.

### Recon layer (nmap, nuclei, ProjectDiscovery)

| Name | Repo | Stars / activity | Tools exposed | Runtime needs | Trust posture | Verdict |
|---|---|---|---|---|---|---|
| PhialsBasement nmap-mcp-server | github.com/PhialsBasement/nmap-mcp-server | 49★, **archived confirmed** (API reports archived true, last push 2026-06-01 was housekeeping before archival) | nmap scans via wrapper | nmap binary | Was the pool favorite for years | **SKIP**, archived |
| imjdl nmap-mcpserver | github.com/imjdl/nmap-mcpserver | 20★, pushed 2025-04-24, dormant | run-nmap-scan with free-form `options` string like "-sV -p 1-1000", get-scan-details, list-all-scans, analyze-scan prompt | Python, python-libnmap, system nmap | Free-form options passthrough reproduces the argument-string risk the OWASP MCP guide warns about (shell wrappers) while adding little over `nmap -oA` whose XML output the agent parses anyway | **SKIP** |
| daedalus mcp-server-nmap | github.com/daedalus/mcp-server-nmap | 1★, pushed 2026-04-21 | python-nmap wrapped | Python, nmap | Same duplication argument | **SKIP** |
| 0xPratikPatil nmap option | could not be located under any obvious name | not found | none confirmed | n/a | n/a | **unverified, likely nonexistent** |
| addcontent nuclei-mcp | github.com/addcontent/nuclei-mcp | 52★, pushed 2025-08-04 | nuclei_scan, basic_scan, vulnerability_resource, add_template, list_templates, get_template. Caching, rate limit, thread config via YAML/env | Go build or release binary, nuclei auto-downloads | This is the **real** scanner wrapper of the two known variants (Go, actual engine integration). Counter to our initial lead assumptions | **SKIP** for the harness; nuclei is a one-shot scan and `nuclei -u <t> -severity high,critical -jsonl -o report.jsonl` gives the agent file output it can grep and reason over directly |
| Spritualkb nuclei-mcp | github.com/Spritualkb/nuclei-mcp | 3★, pushed 2025-07-30 | create_note, summarize_notes, note:// resources | Node | Verified fun fact: README and code show this is still the default TypeScript MCP scaffold with a notes demo attached. It contains **zero nuclei functionality** despite the name | **SKIP** |
| crazyMarkyTSB mcp_nuclei_server | could not be found under this name via GitHub API or search | not found | n/a | n/a | n/a | **unverified** |
| cyproxio mcp-for-security | github.com/cyproxio/mcp-for-security | 632★, pushed 2026-03-30. Biggest multi-tool collection in the pool (nmap, sqlmap, ffuf, masscan and more) | Per-tool MCP servers wrapping each CLI's arguments | Each underlying tool installed regardless. Partial or no Docker isolation depending on tool | Collection pattern means each CLI still must exist locally, so MCP adds process hop and input-handling risk with no state gain | **MONITOR** as reference material, not installed here |
| MorDavid ExternalAttacker-MCP | github.com/MorDavid/ExternalAttacker-MCP | 78★, pushed 2025-04-06 | Natural-language dispatch over subfinder, naabu, httpx, cdncheck, tlsx, ffuf, gobuster, dnsx | Go toolchain plus every ProjectDiscovery/ffuf binary individually installed | Best-made entry of the NL-to-CLI genre and still redundant here. All those binaries must be installed first either way, and each is a natural one-shot with file output (subfinder -all -json, httpx -json) that our shell-fluent agent composes freely | **SKIP** |
| schwarztim security-mcp-tools | github.com/SchwarzTim/security-mcp-tools | 3★, pushed 2026-11-13 | MCP servers calling tools over SSH on a remote Kali host | SSH reachability to a Kali machine | The SSH-to-Kali pattern at least isolates tools off the Mac, but the Mac-to-Kali round trip removes the very locality that could justify MCP here, and the account has shell on that host regardless | **SKIP** |

### Exploitation and passwords

| Name | Repo | Stars / activity | Tools exposed | Runtime needs | Trust posture | Verdict |
|---|---|---|---|---|---|---|
| GH05TCREW MetasploitMCP | github.com/GH05TCREW/MetasploitMCP | 771★, 217 forks, created 2025-04-13, last meaningful push 2026-02-05 | list_exploits, list_payloads, run_exploit, run_auxiliary_module, run_post_module, generate_payload, list_active_sessions, send_session_command, terminate_session, list_listeners, start_listener, stop_job | Metasploit Framework installed (brew installable on macOS), `msfrpcd -P pw -S -a 127.0.0.1 -p 55553` running, Python 3.10+ | Best in this category. Bounded RPC client speaking msfrpcd over a local socket, no local shell execution. README carries its own responsible-use warning, appropriate for exploitation modules. send_session_command runs commands inside active sessions on the target, which is inherent to authorized pentest work | **USE when exploitation work begins**, until then stays uninstalled. Session state held in msfrpcd across calls is exactly where MCP beats CLI probing. Pin expectations accordingly: no pushes since February 2026 |
| HappyHackingSpace mcp-hydra | github.com/HappyHackingSpace/mcp-hydra | 16★, **archived confirmed** (archived true on API pull, last push 2025-06-13) | Hydra attacks via wrapper | hydra binary | Was the recommended hydra wrapper | **SKIP**, archived. `hydra -l user -P wordlist target ssh` needs no MCP intermediary |
| MorDavid Hashcat-MCP | github.com/MorDavid/Hashcat-MCP | 27★, pushed 2025-06-05, effectively frozen since | smart_identify_hash, crack_hash, crack_multiple_hashes, auto_attack_strategy, benchmark, GPU status, batch processing | Python, hashcat executable, HASHCAT_SAFE_DIRS allowlist env for wordlists (recommended) | Genuinely well designed: safe-dir allowlists, claimed input sanitization, no shell interpolation, bounded attack modes. Real added value would come from multi-hour cracking session tracking, which raw CLI does awkwardly | **MONITOR**; activate if cracking enters scope (Auth0 flows rarely produce crackable material) |
| sqlmap wrappers | no single dedicated repo. Credible cluster instead: cyproxio/mcp-for-security (SQLMap tool included, 632★), f1tz/mcp-for-security-python (43★), drcrypterdotru/sqlmap-skynet (109★, pushed 2026-02-26), i3T4AN/Kali_Linux_MCP (10★) | See left | SQLMap core with varying orchestration layers. Plain tool wrappers in the cyproxio and f1tz collections; sqlmap-skynet adds AI-driven phased workflows plus MCP agent tools | sqlmap binary; sqlmap-skynet adds an autonomous phase engine that decides scan aggression on its own | Autonomous variants are unsupervised traffic generators. Against bug bounty targets, auto-tuned aggression is a risk to scope and rate limits; keep humans on risk/level settings | **MONITOR**, nothing earns an immediate slot. A Bash-composed `sqlmap -u <url> --batch --risk=2 --level=3` with parsed output keeps tuning visible in agent transcripts |

### AD intelligence

BloodHound is out of the day-one path for this harness, so the AD layer becomes pure triage rather than deployment ranking.

| Name | Repo | Stars / activity | Tools exposed | Runtime needs | Trust posture | Verdict |
|---|---|---|---|---|---|---|
| MorDavid BloodHound-MCP-AI | github.com/MorDavid/BloodHound-MCP-AI | 385★, pushed 2025-06-02 | 75+ attack-path analysis tools derived from BloodHound CE Cypher queries (Kerberoastable users to Domain Admins, NTLM relay candidates, ESC misconfigurations, inactive privileged accounts) | BloodHound CE 4.x with a populated Neo4j instance (bolt URI, username, password env vars), Python 3.8+ | Read-mostly graph querying over historical collection data, effectively a read layer over recon artifacts. Effectively zero collateral risk profile beyond credential handling on the Neo4j connection | **MONITOR**, activates whenever domain-based targets enter scope |
| stevenyu113228 bloodhound-mcp | github.com/stevenyu113228/bloodhound-mcp | 165★, single-code-day project pushed 2025-04-04, dormant ever since | Cypher query execution against BloodHound CE backend, fewer curated abstractions than MorDavid's take | Similar Neo4j setup | Same read-layer idea but a one-push-wonder history; raw Cypher execution is broader tooling than MorDavid's curated query set | **SKIP** in favor of MorDavid's variant |
| xpn mythic_mcp | github.com/xpn/mythic_mcp | 81★, pushed 2025-03-20, single-day POC by Will Schroeder (exploration playground, not production) | Exposes Mythic C2 operations as MCP tools for research purposes | A running Mythic instance | For a Bug Bounty focused harness this stays entirely out of scope; C2 operation is a separate operational commitment far past bounty hunting | **SKIP**; revisit only if a red-team engagement surfaces |

Total pool consensus on post-exploration tooling: off-topic for a bounty hunter targeting public bug bounty programs. Neither BloodHound nor Mythic belongs near this first wave deploy set despite their respectable engineering.

### Code and secrets

| Name | Location | Activity | Tools exposed | Runtime needs | Trust posture | Verdict |
|---|---|---|---|---|---|---|
| Semgrep MCP | Moved into the main semgrep repo at cli/src/semgrep/mcp; install via `uvx semgrep-mcp`; package name semgrep-mcp on PyPI; mirrors: ghcr.io/semgrep/mcp, https://mcp.semgrep.ai | Old standalone repo semgrep/mcp showed 688★ when archived (pushed 2026-10-28, archiving notice links to new home); official support continues inside the main product | Scanning workspace code for vulnerabilities with Semgrep rules, SAST-style finding generation informed by code context | uv/uvx or Docker; cloud endpoint option additionally accepts a bearer token and ships findings to semgrep.ai's online triage surface | Best in class for this pool. First-party vendor packaging pip-distributed directly from within the semgrep product, no ad-hoc wrapper vendor. Use the local stdio build to keep source code on-machine; the SSE/LM Studio cloud option discloses who processes your data where | **USE**, strongest code-layer pick for reviewing Next.js app code between audits |

Trufflehog does not have an official MCP server. Verified twice: no repo trufflesecurity/trufflehog-mcp exists despite one aggregator listing it as "official, 377★", and a search across GitHub surfaced no other authoritative candidate. Closest existing artifact is a fork postrv/trufflehog-with-mcp adding an `mcp` subcommand to the trufflehog CLI; it sits at 0★ with no pushes since January 2026 and is a curiosity not a dependency. Direct conclusion: brew install trufflehog covers secrets scanning fully; `trufflehog git <repo-url> --results=verified --json > out.json` plays perfectly into the Bash-fluent agent's hands. gitleaks resolves identically after search found no active MCP wrapper for it.

## What to do with it

Ranked installation order for this harness, along with .mcp.json entries (drop into `.claude/mcp.json` / `.mcp.json` shape).

1. **burp** (official PortSwigger extension) the moment Burp setup happens for web testing. Install extension in Burp from BApp Store ("MCP Server", v1.4.0+, any edition incl. Community), tick Enabled in the MCP tab, leave approvals on initially. Claude Code config:

```json
{
  "mcpServers": {
    "burp": { "type": "http", "url": "http://127.0.0.1:9876/mcp" }
  }
}
```

That exact snippet comes straight from PortSwigger's own `plugins/burp-suite-mcp-server/.mcp.json`, so it tracks upstream shape. Two things make this pick sing for Auth0/OIDC flows specifically: browsing live proxy history (regex filtered) for ID-token flows, OIDC redirects and CORS quirks, and sending crafted HTTP/1.1 or HTTP/2 requests through Burp with approval as the human gate. Attacking Vercel-hosted Next.js apps for cache-deception or request smuggling lands directly in this wheelhouse.

2. **semgrep** with local stdio mode, review-source and first-party audit coverage for our Next.js/SDK work:

```json
{
  "mcpServers": {
    "semgrep": {
      "command": "uvx",
      "args": ["semgrep-mcp"]
    }
  }
}
```

Add `"docker", "run", "-i", "--rm", "ghcr.io/semgrep/mcp", "-t", "stdio"` args instead of uvx if preferring the pinned container route.

3. **zap** IF a ZAP-first automated scanning flow gets picked over pure-Burp (pick exactly one of ZAP-official-add-on OR dtkmn Docker variant).

Official ZAP add-on variant, chosen for ZAP-side crawling/scanning/alerts simplicity:

```json
{
  "mcpServers": {
    "zap": {
      "type": "http",
      "url": "https://localhost:8282/",
      "headers": { "Authorization": "<generate-security-key-under-Options-MCP-Integration>" }
    }
  }
}
```

Note "Secure Only" defaults true, hence https above. Confirm exact endpoint suffix (root versus `/mcp`) with a one-time `curl -k https://localhost:8282/` probe; docs advertise localhost:8282 generally.

dtkmn Docker variant if wanting job queue, tool scopes, rate limiting and audit events (best fit where heavy automation pops):

```json
{
  "mcpServers": {
    "zap-scanner": {
      "type": "http",
      "url": "http://127.0.0.1:<port-from-docker-compose>/mcp",
      "headers": { "Authorization": "Bearer <api-key-generated-at-bootstrap>" }
    }
  }
}
```

Port/auth-key names follow their docker-compose bootstrap; fill from whichever binding `.env` sets. Their repo publishes a Claude Code connector plugin ("MCP ZAP Connect"), which may make manual JSON assembly unnecessary. Check `docs/getting-started` on that path first.

4. **metasploit** held as the known next addition, only deployed when exploit-validation needs arise (say RCE confirmation pivoting off a nuclei hit). On that day: `brew install metasploit`, start msfrpcd, then wire:

```json
{
  "mcpServers": {
    "metasploit": {
      "command": "python3",
      "args": ["/path/to/MetasploitMCP.py", "--transport", "stdio"],
      "env": {
        "MSF_PASSWORD": "<rpc-password>",
        "MSF_SERVER": "127.0.0.1",
        "MSF_PORT": "55553"
      }
    }
  }
}
```

with `msfrpcd -P <rpc-password> -S -a 127.0.0.1 -p 55553` already running. Until then this stays out of the config; idle MCP servers expand context menus without benefit.

Everything reconnaissance remains deliberate CLI territory, invoked through Bash and read back as structured output: `subfinder -d <domain> -all -recursive -json -o subs.json`, `httpx -l subs.json -title -tech-detect -json -o alive.json`, `nuclei -l alive.json -severity critical,high,medium -rl 50 -jsonl -o findings.jsonl`, `nmap -sV -p- -oA baseport <host>`. That chain matches the agent's existing strengths with no added moving parts, and it parallelizes across bash invocations trivially.

Security angle honored throughout: bounded-action servers won every tiebreak. Generic executors lose because the harness already has one well-gated shell channel and duplicating it widens blast radius. Incident evidence found so far stays at the advisory level (OWASP, Microsoft, maintainer warnings); treat remaining wrapper classes accordingly.

## Gaps and confidence

- Wrapper-specific injection incidents: no published CVEs or concrete compromise posts were found naming these specific offensive wrappers (dual-engine searched across Exa and Parallel, plus OWASP and Microsoft guidance). The warning landscape is currently pattern-level: OWASP MCP Security Testing Guide names shell-wrapper and god-tool antipatterns, Microsoft's MCP05 Azure guidance walks command injection scenarios generically, magichrist/kmcp self-documents its generic_command escape hatch as dangerous with a maintainer warning to never expose it publicly. Treat "which popular wrapper had which injection issue" as an open question pending deeper CVE-triage research.
- Command-name fragment "aiptx" from the initial brief could not be matched to any organization, repository or publication despite dual-engine searching. Nothing in findings depends on it. Analogous named warnings (kmcp's generic_command caution, owasp antipatterns) substitute contextually.
- Additional verification gaps admitted outright: "crazyMarkyTSB/mcp_nuclei_server" and "0xPratikPatil nmap MCP" could not be located under any plausible name permutation, so they carry no star count, no tools listing, no runtime readout.
- ZAP dtkmn exact MCP-over-HTTP port and auth header specifics were inferred from their README conventions, not boot-tested (Docker setup not stood up locally for this run). Similarly the exact endpoint suffix for the ZAP official add-on (whether `/mcp` appended or root JSON-RPC accepted) needs a one-minute runtime probe on first configure.
- PortSwigger repo star count (29★) dramatically understates its real-world backing since the repo was freshly recreated November 2026 with prior BApp-distributed lineage going back further. Trust the vendor and BApp update cadence signal (last release 06 Nov 2026), not raw stars here.
- Aggregator quality finding: marketing aggregator sites were deliberately avoided per instructions, and the AgentRank index was caught publishing incorrect repo locations (nonexistent `owasp/zap-mcp-server` and `trufflesecurity/trufflehog-mcp`). Some truth existed underneath each claim (ZAP really does have an official MCP server shipped as an in-product add-on rather than a standalone repo; TruffleHog truly lacks one), reinforcing the standing decision to mine such indexes for leads only, never facts.
- Confidence in overall rankings: **high** for top picks and skips (every installed-path claim traced to primary source on 2026-12-02), **medium** for dtkmn and ZAP-official configure-shape snippets until boot-tested, **low** for nmap-pool marginalia given several unverifiable leads remain in the candidate set.
- Architecture-split position on "CLI vs MCP": directly evidenced earlier (state-holding tools in the first bucket, stateless in the second), stands firm even if individual wrapper rankings shift. This split deserves reassessment if any target brings long-lived C2-like backend components into scope.

## Sources

Primary (fetch date 2026-12-02):

- github.com/PortSwigger/mcp-server (repo, README, source tree, plugins/burp-suite-mcp-server/.mcp.json, skills/burp-mcp/SKILL.md)
- portswigger.net/bappstore/9952290f04ed4f628e624d0aa9dccebc (BApp listing, v1.4.0, updated 06 Nov 2026, edition support, feature/tool listing)
- github.com/GH05TCREW/MetasploitMCP (README including security considerations section, tools listing, prerequisites)
- zaproxy.org/blog/2026-04-02-zap-mcp-server (announcement, full tools/resources/prompts listing, alpha disclosure)
- zaproxy.org/docs/desktop/addons/mcp-integration and .../addons/mcp-integration/mcp-tools (tools specification including history-entry field selection and truncation metadata; security key mechanics; localhost-only rationale)
- github.com/dtkmn/mcp-zap-server (README: operator controls, scopes, policy bundles, rate limits, audit events, Apple Silicon package caveat)
- github.com/addcontent/nuclei-mcp (README confirming real scanner integration, tools list including nuclei_scan/basic_scan/template management, caching/rate-limit configuration)
- github.com/Spritualkb/nuclei-mcp (README confirming it remains an unrelated TS notes-scaffold, no nuclei functionality despite the repo name)
- github.com/Cyreslab-AI/burpsuite-mcp-server (REST-API limitation disclosure, config requirements, tool descriptions)
- github.com/N0el4kLs/BurpMCP (purpose statement confirming proxy-history-retrieval focus, installation/config requirements)
- github.com/MorDavid/Hashcat-MCP (features listing safe-dir allowlisting and input validation claims)
- github.com/MorDavid/BloodHound-MCP-AI (README, 75+ tools claim, prerequisites, sample queries)
- github.com/MorDavid/ExternalAttacker-MCP (README tools list and install steps showing underlying CLI dependencies each require separate install)
- github.com/imjdl/nmap-mcpserver (tool definitions, notably run-nmap-scan accepting free-form options string)
- github.com/cyproxio/mcp-for-security, github.com/drcrypterdotru/sqlmap-skynet, github.com/f1tz/mcp-for-security-python (surrounding credible-wrappers evidence base)
- github.com/magichrist/kmcp (self-disclosed generic_command escape-hatch warning and hardening recommendations)
- github.com/OWASP/MCP-Security-Testing-Guide/blob/main/04.%20Secure%20MCP%20Development.md (shell-wrapper/god-tool antipattern definitions, command execution safety checklist)
- microsoft.github.io/mcp-azure-security-guide/mcp/mcp05-command-injection/ (command injection risk model, parameterized-execution guidance)
- Live GitHub API pulls, 2026-12-02, for stargazers_count/pushed_at/archived flags on all repos named above, plus PhialsBasement/nmap-mcp-server and HappyHackingSpace/mcp-hydra archived-flag confirmation
- zaproxy.org/addons (marketplace tracker confirming mcp add-on v0.4.0, alpha status, ZAP Dev Team authorship, last updated 2026-08-26)
- trufflesecurity.com/trufflehog and github.com/trufflesecurity/trufflehog (official product presence, no MCP offering disclosed)
- github.com/postrv/trufflehog-with-mcp (fork README confirming unofficial nature of its `trufflehog mcp` addition)
- github.com/okanyildiz/awesome-security-mcp (best-practices numbering and offensive-tools rule citation)

Secondary (lead-mining only, not trusted for facts per discovered inaccuracies):

- agentrank-ai.com/blog/best-mcp-servers-security/ (found listing nonexistent repo slugs owasp/zap-mcp-server and trufflesecurity/trufflehog-mcp as "official"; treated as lead-mining source only)
- www.skillpack.co/solutions/trufflehog (corroborates absence of an official trufflehog MCP)
- Local clone github.com/scboln/Offensive-MCP-Servers-List (candidate enumeration only)
