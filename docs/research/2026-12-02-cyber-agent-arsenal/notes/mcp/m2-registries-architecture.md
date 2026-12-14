---
title: "Registries And Architecture Review"
type: research
group: mcp
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Big Registries Architecture Review
Researched 2026-12-02 · Sources inline

## Bottom line

The containerized registry (Hackerdogs) is real, company-backed, and usable locally without their platform, but its Docker Hub images are already months stale for fast-moving scanners. The npm monorepo story (aiptx) mostly fails verification. The remote-Kali-over-SSH pattern (schwarztim generalizes it) is the strongest structural idea in the batch and is the right reserve layer for this harness.

For the architecture question the answer is A first. Install the daily-driver CLIs (nuclei, ffuf, subfinder, httpx, dnsx, jwt_tool) bare on macOS via brew/go/pipx and drive them straight through the existing Bash tooling with zero new MCP. Add one persistent local Kali VM over a plain SSH alias as the rare/heavy-tool layer (sqlmap, seclists, later MobSF/ghidra), invoked with plain `ssh kali <tool>`, not per-tool MCP wrappers. Skip the per-tool wrapper farm (B) and the full containerized MCP farm (C farm). Revisit only if tool sharing across agents or output shaping ever justifies standing MCP servers.

## Findings

### hackerdogs-ai/hd-mcpservers-docker (VERIFIED real, vendor-backed)

- Backers. Hackerdogs Inc., San Ramon CA, filed 2025-10-02, CEO Tejaswi (Tej) Redkar, ex-CPO Sumo Logic and LogicMonitor, ex-VP AppDynamics. Per his LinkedIn he joined Microsoft AI around Sep 2026 and declared Hackerdogs open source. Roughly 1 to 10 people. So this is a small company's registry, not a community one.
- Numbers. 5 stars, 5 forks, Apache-2.0, created 2026-03-01, pushed 2026-12-01 (active repo). `mcpfarm/port-map.json` has 401 entries on unique ports 8100 to 8713. Docker Hub org `hackerdogs` holds 496 repos. The images are real multi-arch builds (verified nuclei-mcp amd64+arm64 digests).
- Counts vs claims. Real categories are network-recon 59, cloud-container 51, web-app 48, osint 42, binary-re 31, vuln-scanning 22, exploitation 19, appsec 15. README says network-recon 52, exploitation 18, plus an "86 misc" table row that does not exist in port-map.json. Slight inflation/drift, no fabrication.
- Port/tool spread check. Ports are unique, dense and sane. Tool picks fit web/API bounty work well (naabu, nuclei, dnsx, tlsx, asnmap, cvemap, uncover, sqlmap, ffuf at ports 8105+). But there is no burpsuite-mcp and no jwt-mcp image (404 on Docker Hub), which are exactly two things this bug bounty context would want. Exploitation category leans AD/offensive internal (metasploit, hydra, hashcat, netexec, responder), less relevant here.
- Deployment model. Both. Primary pitch is their hosted platform (login, Tools Catalog, API keys encrypted at rest on their side, scan content processed per their ToS disclaimer). Crucially the repo documents standalone local use too. `docker run -d -p <port>:<port> -e MCP_TRANSPORT=streamable-http hackerdogs/<tool>:latest`, or stdio inside the image, with the README stating "No API key is required when running outside the farm". The farm mode adds Caddy, API keys and a UI.
- Supply-chain taste. Cleanest of the batch. Sampled nuclei-mcp dir holds only Dockerfile, mcp_server.py (FastMCP), requirements.txt, test.sh, test-results.txt. No bundled blobs found. Dockerfile is multi-stage golang build, runs as non-root `mcpuser`. Server code uses `asyncio.create_subprocess_exec` with shlex-split args passed by the caller LLM (no shell injection vector at exec level, flags fully caller-chosen). No telemetry phone-home found in standalone mode; INFO logging goes to stderr only.
- Main weakness. Images pin nothing and were last pushed Jun-Jul 2026 (nuclei-mcp 2026-06-23, naabu 2026-06 wait, actually naabu 2026-07-03, sqlmap 2026-07-04, subfinder 2026-07-04, ffuf 2026-06-23, metasploit 2026-07-03). Repo moves weekly but Hub rebuilds stopped around July. That means scanner binaries and nuclei template snapshots inside are roughly five to six months old on 2026-12-02. Pull counts are modest (sqlmap-mcp 1006, naabu-mcp 870, metasploit-mcp 742, most others under 350). For bounty work you would rebuild from source locally anyway.

### aiptx/aiptx-mcp (mostly FAILS verification)

- It is a same-day fork of candidate 3, not an independent project. GitHub marks it a fork, created 2026-01-12T19:52Z versus hackersatyamrastogi/pentesting-cyber-mcp created 2026-01-12T12:56Z the same day. The GitHub account `aiptx` was created that same day too, has zero followers, no name/bio/company, made its only push on creation day, and never since (pushed_at 2026-01-12T17:26Z). The sole contributor listed in the fork is satyamrastogi himself. Stars 4.
- The npm claim does not hold. As of 2026-12-02 every sampled package (@mcp-security/nmap, nuclei, ffuf, subfinder, sqlmap, burpsuite, metasploit, unified) returns 404 from the npm registry. The README claim "Production-ready, published on npm with semantic versioning" is currently false. Download signals for the claimed packages are therefore zero by definition. The only related package on npm is @iflow-mcp/hackersatyamrastogi-pentesting-cyber-mcp, a third-party iFlow republish from 2026-02-27 pulling about 31 downloads per month.
- What survives is inherited from upstream: honest heavy security warnings about command injection and root/admin risk. Maintenance cadence is zero for ten-plus months. Treat this fork as noise and cite the original instead.

### hackersatyamrastogi/pentesting-cyber-mcp (partially verified, dormant but honest)

- Backer is a real person. Satyam Rastogi, Director InfoSec & DevOps at BAMKO, GitHub account since 2019, 47 followers. MIT licensed, 37 stars, 10 forks. Created 2026-01-12, last push 2026-01-27. One activity burst then dormancy for over ten months.
- Code quality checked against servers/nuclei/src/index.ts. It is a thin but genuine wrapper. One `do-nuclei` tool spawns the binary via node-pty with an args array (`-u` from a zod-validated URL, `-silent` default), strips ANSI codes, returns text. No shell string interpolation, so injection risk stays moderate. There is also `get-nuclei-tags` which fetches TEMPLATES-STATS.json live from raw.githubusercontent.com on each call, a runtime network dependency worth knowing during engagements (not telemetry, benign).
- Verdict against maturity/honesty. Not stubs, but shallow single-tool wrappers with typos and no hardening beyond zod checks. The honest parts are prerequisites stated clearly (underlying CLI must exist locally) and accurate tool tables. Fifty servers of copy-paste structure means metadata breadth outruns depth. Fine as reference code if you ever want the B option.

### schwarztim/security-mcp-tools (pattern winner, not the codebase)

- Backer. Timothy Schwarz, QVC Group, describes his work as enterprise security and AI enablement. Personal project, MIT, 3 stars, 71 open issues dominated by dependabot updates across the many per-tool package.json dirs. Created 2026-04-10, last push 2026-11-13.
- Architecture confirmed. Every server executes tools over SSH on a remote Kali host using an ssh config alias (default host name `kali`), with env vars for user/key and an NMAP_LOCAL=true escape hatch for running on the Mac directly. Sampled nmap code is the best engineering in the whole field of candidates. Target and port regex validation blocks shell metacharacters before spawn, nmap XML is parsed into structured results, outputs come back as clean Markdown rather than raw ANSI spew. Tool breadth covers the full Kali spectrum including AD attack paths, C2 and tunneling, which suits enterprise AD pentesting more than public web/API bounties.
- Is remote-Kali-over-SSH the cleanest Mac isolation? Yes, and it generalizes better than the 35 separate TypeScript servers suggest. One VM owns the whole official toolchain, upgrades once per dist-upgrade, snapshots before risky work, keeps every root-needing daemon off the macOS side entirely, and needs zero new supply chain beyond one Linux image source. Local spec needed is minimal because scanning is bursty and CPU-bound only in short stretches. Two vCPU and 4GB RAM in UTM/Lima or a tiny VPS carries the entire set fine. Provisioning cost is roughly $0 monthly for a local VM on this Mac, or in the region of $5 to $24 per month if an external box is ever wanted for IP separation. Setup time lands around two to four hours including key-only ssh config and metapackages. I would keep it out of MCP though, invoking with plain `ssh kali sqlmap ...` through existing Bash allowlists instead of maintaining dozens of TS processes that add protocol ceremony while wrapping shell commands one-for-one.

### neptune1212/MCP_servers_cybersecurity (early stage confirmed, agree SKIP)

Created 2025-05-05, last push 2025-05-31, stale for eighteen months, 3 stars, 1 fork, about 43KB total, no root license file found via the GitHub API. FastMCP Python modules (nmap, msfrpc, sqlmap, nikto, wpscan, gobuster, wfuzz, nuclei, commix, xsser) wired through docker-compose plus a devcontainer. Small detail worth a caution flag: the compose stack defaults MSF_PASSWORD to "yourpassword". Roadmap promises (Burp, OpenVAS, dashboard) stayed promises. Nothing wrong here, simply too early and abandoned too long to bet anything on.

### Architecture comparison

| Criterion | A Bare CLIs via Bash | B Per-tool local MCP wrappers | C farm (HD-style) | C single Kali VM over plain SSH |
|---|---|---|---|---|
| Host cleanliness | Good. No daemons, no root need, permission-gated | Same as A plus extra node/python layers | Best tool isolation per non-root container | Best real isolation. Whole toolchain never touches macOS |
| Blast radius containment | Limited to brew/go-pip binaries and harness gates | Equal to A today; wrapper staleness adds risk | Strong per-image, but Hub staleness invites silent drift to old bugs/templates | One snapshot/rebuild target holds everything |
| Agent iteration speed | Fastest. Direct flags to stdout, instant retries | Adds round trip + schema latency per call, often slower than typing `-jsonl` yourself | HTTP endpoint lookup, memory pressure, still a round trip per scan | Same as A once ssh alias exists (`ssh kali ffuf ...`) |
| Token overhead | Lowest. Zero standing schemas, compact via `-silent`/`-jsonl` pipes | Each registered server burns resident schema tokens even unused, worst at 20-50 servers | Highest. Hundreds of tool schemas if attached broadly | Lowest, uses Bash not MCP |
| One-time provisioning cost | About 30 min brew/go setup, Brewfile pins versions | Weeks if writing; hours per adopted server if reusing satyam/schwarztim repos (including node-pty Apple Silicon risk seen in satyam deps) | Hours for a profile subset, days for full farm plus ongoing rebuild tracking | Two to four hours once |
| Ongoing maintenance | Rare, deliberate version bumps only | Highest. Wrapper rot shown by both satyam (dormant ~10 mo) and schwarztim (71 dependabot issues) | Must watch upstream vendor cadence (Hub rebuild gap Jun to Dec 2026 observed) | Single apt upgrade occasionally |
| Fit for Auth0/OIDC + Next.js targets | Excellent, these need curl/nuclei/jwt_tool/sqlite-labs style cli scripting more than Kali breadth | Neutral-to-positive for occasional XML shaping (e.g., jwt/nmap parsing) | sqlmap/nikto/wpscan containers available now (verified images) | Full strength eventually including MobSF/ghidra for the mobile phase |
| ToS/rate-limit respect | Same capability everywhere. nuclei `-rl/-rate-limit`, ffuf rate caps, or explicit sleep/workflow steps all apply identically wherever execution happens. Harness approval gating unchanged by architecture choice | Identical to A | Identical; more surfaces need config discipline to avoid stray concurrent scans | Same as A/B |

## What to do with it

Recommendation. Rank A first, C-single-Kali-box-over-plain-SSH second (reserve layer), HD-images-per-needed-tool third as an alternative flavor of A when Docker isolation is preferred, reject B and any full C farm at this scale.

Concrete provision plan:

Day 1, about 30 minutes. Set up daily drivers bare-metal pinned in a committed Brewfile.

    brew install nuclei subfinder httpx dnsx ffuf
    # jwt_tool (ticarpi/jwt_tool): git clone + pip install -r requirements.txt, use via venv/pipx
    # Auth0/OIDC targets: drive with existing curl/python scripting inside harness Bash

Keep harness prompt rules engagement-scoped: only declared targets, rate limits explicit on every heavy command (`-rl 30`, `-rate 50`, `-batch`), explicit human confirm gate before any active scan leaves the laptop.

Reserve layer, day X, two to four hours, done once. Create UTM (Apple Silicon) or Lima Debian/Kali VM at 4GB RAM / 2 vCPU with about 30GB disk. Only install metapackages that earn their disk (sqlmap, seclists, wpscan, hydra) keeping metasploit/MobSF/MobSF-era tools out until the mobile phase starts. Configure key-only ssh as alias `kali` in ~/.ssh/config with `ControlMaster auto` so successive calls feel local-fast. Snapshot the pristine state for rollback between engagements. Drive everything through plain Bash as `ssh kali <tool> <args>`, no MCP registration anywhere.

Adopt-nothing verdict for the specific candidates researched. None earns permanent slots in the harness today. Hackerdogs' port-map.json becomes my enumeration shorthand whenever someone asks what tooling could exist in this space. satyam and schwarztim become copy-from references for future xml/json wrapper needs, only if evidence shows direct-output handling genuinely costing agent time/token efficiency on some specific tool.

Revisit triggers:
- Promote any frequently-used VM tool to bare metal on macOS after roughly three engagements prove repeat demand, rebuilding it into the pinned list.
- Build a wrapper in-house only when a specific tool's raw output makes Claude visibly flail more than twice, and prefer contributing validation/XML-parse logic upstream (schwarztim already merged dependent module fixes) or adopting theirs wholesale over starting fresh.
- Check back quarterly, next look around 2027-03: whether HD resumes Docker Hub rebuilds (it had a Jun-Dec 2026 gap), whether satyam breaks Jan 2026 dormancy, whether any repo grows enough organic stars/forks (>100) to signal adoption confidence or regression toward wrapper monoculture.

## Gaps and confidence

- Confidence high on HD image reality, port-map count, category totals, and the aiptx npm-404 finding, all checked against primary sources (GitHub API, raw.githubusercontent.com, Docker Hub API, npm registry) on 2026-12-02.
- Confidence medium on Docker Hub pull counts as popularity signals (small numbers move easily) and on exact non-public engineering practices inside the biggest HD images like metasploit-mcp where I only sampled build/top-level files for two of the 496.
- Confidence low on whether Hackerdogs will sustain rebuilds post-founder-Microsoft transition, and correspondingly medium-low on treating their future images as maintenance-free dependencies.
- Lowest-value residual unknowns held intentionally. Did not audit every one of 400 mcp_server.py files for injection-hardening variance, and skipped verifying Schwarztim's earlier sec-nmap-mcp history despite README hints of prior iteration.
- Excluded as instructed. VPN split tunneling and scan traffic network-layer isolation remain out of scope pending separate decision.

## Sources

Primary:
- https://github.com/hackerdogs-ai/hd-mcpservers-docker (GitHub repo + API metadata)
- https://raw.githubusercontent.com/hackerdogs-ai/hd-mcpservers-docker/main/mcpfarm/port-map.json
- https://raw.githubusercontent.com/hackerdogs-ai/hd-mcpservers-docker/main/nuclei-mcp/Dockerfile
- https://raw.githubusercontent.com/hackerdogs-ai/hd-mcpservers-docker/main/nuclei-mcp/mcp_server.py
- https://hub.docker.com/v2/repositories/hackerdogs/ (org data: nuclei-mcp, naabu-mcp, sqlmap-mcp, metasploit-mcp, hydra-mcp, hashcat-mcp, ffuf-mcp, subfinder-mcp)
- https://github.com/aiptx/aiptx-mcp (repo + API metadata)
- https://github.com/hackersatyamrastogi/pentesting-cyber-mcp (repo + API metadata)
- https://raw.githubusercontent.com/hackersatyamrastogi/pentesting-cyber-mcp/main/servers/nuclei/src/index.ts
- https://github.com/schwarztim/security-mcp-tools (repo + API metadata)
- https://raw.githubusercontent.com/schwarztim/security-mcp-tools/main/tools/nmap/src/index.ts
- https://raw.githubusercontent.com/schwarztim/security-mcp-tools/main/tools/nmap/README.md
- https://github.com/neptune1212/MCP_servers_cybersecurity (repo + API metadata)
- https://registry.npmjs.org/@mcp-security%2Fnmap etc (multiple queries returning 404, checked 2026-12-02)
- https://api.github.com/users/{aiptx, hackersatyamrastogi, schwarztim, neptune1212, hackerdogs-ai}
- https://hackerdogs.ai (company page, self-published/vendor)
- https://www.linkedin.com/in/tejaswiredkar (self-published/vendor)
- https://www.bizprofile.net/ca/san-ramon/hackerdogs-inc (state filing aggregator, secondary)

All facts above carry their verification date of 2026-12-02. Vendor-published sources are flagged inline where used.
