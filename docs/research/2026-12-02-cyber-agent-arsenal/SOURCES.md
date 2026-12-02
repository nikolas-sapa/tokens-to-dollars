# Sources

Every source cited anywhere across the run's notes, deduplicated, fetched as of 2026-12-02 on Exa and Parallel engines by fourteen agents. Vendor-published material is flagged inside the citing note where it appears, not here.

Example placeholders such as target.example are excluded.

## Program scope and policy
- https://bugcrowd.com/engagements/auth0-okta · primary · fetched via parallel extract, policy hash logged in t2d RoE manifest
- https://bugcrowd.com/engagements/okta · primary
- https://hackerone.com/okta · primary
- https://auth0.com/.well-known/security.txt · primary
- https://auth0.com/blog/auth0-launches-bug-bounty-program/ · vendor-published
- https://sec.okta.com/articles/cisasecurebydesign1/ · vendor-published
- http://127.0.0.1:9876/mcp · local endpoint reference for Burp PortSwigger mcp-server
- https://localhost:8282/ · local endpoint reference for the official ZAP MCP add-on

## Plugin libraries and skill packs
- https://github.com/SnailSploit/Claude-Red · primary · CHANGELOG at https://github.com/SnailSploit/Claude-Red/blob/main/CHANGELOG.md · site https://snailsploit.com/claude-red · API snapshot https://api.github.com/repos/SnailSploit/Claude-Red · trend https://gittrend.io/repo/SnailSploit/Claude-Red
- https://github.com/AnandJogawade/Zazy-Pentest-Plugin-for-Claude · primary · releases page plus https://gitstars.io/repo/github/AnandJogawade/Zazy-Pentest-Plugin-for-Claude · coverage https://sectools.dev/item/zazy-pentest-plugin-for-claude · community status https://claudeers.com/zazy-pentest-plugin-for-claude · author posts https://www.linkedin.com/posts/anand-jogawade_bugbounty-penetrationtesting-offensivesecurity-activity-7528157576308469761-h_Xi · review https://medium.com/meetcyber/zazy-bringing-ai-powered-autonomous-penetration-testing-into-claude-code-fed67a542603 · HexStrike context https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/ https://brandefense.io/odin-research/what-is/hexstrike-ai/ https://llms-technical-reviews.com/p/hexstrike-ai/ https://github.com/0x4m4/hexstrike-ai
- https://github.com/jassics/awesome-claude-security · primary marketplace
- https://github.com/trailofbits/skills · primary
- Agentic-Bug-Hunter at https://github.com/awarexone/Agentic-Bug-Hunter · canonical per g1, was shuvonsec, confirmed via API 301
- https://github.com/securityfortech/hacking-skills · primary
- https://hysenlabs.com/projects/transilienceai-communitytools · secondary listing of transilienceai/communitytools
- https://github.com/Eyadkelleh/awesome-skills-security · primary
- https://github.com/akashrpatil/awesome-offensive-security-skills · primary
- https://github.com/1ikeadragon/awesome-offsec-claude · primary
- https://github.com/ghostsecurity/skills · primary
- https://github.com/0xiehnnkta/nemesis-auditor · primary
- https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security · primary, official Claude Security plugin v0.13.x from miss-hunt
- https://blog.readysetgo.website/blog/claude-code-web-security-lab-partner/ · third-party review referenced in p5

## MCP servers, registries, wrappers
- https://github.com/PortSwigger/mcp-server · primary official Burp
- https://github.com/N0el4kLs/BurpMCP · primary
- https://github.com/Cyreslab-AI/burpsuite-mcp-server · primary
- https://github.com/dtkmn/mcp-zap-server · primary
- ZAP official add-on discovered during research, endpoint documented in notes/mcp/m1-offensive-mcp-shortlist.md
- semgrep-mcp entry points https://mcp.semgrep.ai and inside main repo under cli/src/semgrep/mcp · primary
- https://github.com/GH05TCREW/MetasploitMCP · primary
- nmap options https://github.com/imjdl/nmap-mcpserver https://github.com/PhialsBasement/nmap-mcp-server (archived) https://github.com/daedalus/mcp-server-nmap
- nuclei options https://github.com/Spritualkb/nuclei-mcp (empty scaffold finding) https://github.com/addcontent/nuclei-mcp
- hydra archived wrapper https://github.com/HappyHackingSpace/mcp-hydra
- BloodHound https://github.com/MorDavid/BloodHound-MCP-AI https://github.com/stevenyu113228/bloodhound-mcp
- Hashcat https://github.com/MorDavid/Hashcat-MCP
- Mythic https://github.com/xpn/mythic_mcp
- ExploitDB wrappers https://github.com/cyberroute/mcp_exploitdb https://github.com/mcaimi/exploitdb-mcp · upstream git mirror https://gitlab.com/exploit-database/exploitdb
- Registries https://github.com/hackerdogs-ai/hd-mcpservers-docker plus raw file probes https://raw.githubusercontent.com/hackerdogs-ai/hd-mcpservers-docker/main/mcpfarm/port-map.json /main/nuclei-mcp/Dockerfile /main/nuclei-mcp/mcp_server.py plus Docker Hub registry probe https://hub.docker.com/v2/repositories/hackerdogs/ plus CA filing https://www.bizprofile.net/ca/san-ramon/hackerdogs-inc plus site https://hackerdogs.ai
- aiptx verification failures https://github.com/aiptx/aiptx-mcp https://registry.npmjs.org/@mcp-security%2Fnmap
- ssh-to-Kali pattern https://github.com/schwarztim/security-mcp-tools plus raw file probes https://raw.githubusercontent.com/schwarztim/security-mcp-tools/main/tools/nmap/src/index.ts /main/tools/nmap/README.md
- https://github.com/hackersatyamrastogi/pentesting-cyber-mcp plus raw file probe https://raw.githubusercontent.com/hackersatyamrastogi/pentesting-cyber-mcp/main/servers/nuclei/src/index.ts
- https://github.com/neptune1212/MCP_servers_cybersecurity
- aggregator lists rejected as proof but mined for leads https://github.com/scboln/Offensive-MCP-Servers-List https://github.com/okanyildiz/awesome-security-mcp https://github.com/insidetrust/awesome-ai-pentest https://github.com/f1tz/mcp-for-security-python
- guidance https://github.com/OWASP/MCP-Security-Testing-Guide/blob/main/04.%20Secure%20MCP%20Development.md Microsoft MCP05 command-injection guidance at microsoft.github.io cited in m1
- security research https://github.com/invariantlabs-ai/mcp-injection-experiments

## Vuln intel candidates checked
- NVD-facing servers https://github.com/cyanheads/nist-nvd-mcp-server (picked) https://github.com/SOCTeam-ai/nvd-cve-mcp-server https://github.com/Aashish-32/cve-lookup-mcp https://github.com/ayitas/mcp-nvd-go https://github.com/gsa-mcp-hackathon/mcp-nvd-server
- HackerOne helper https://github.com/PatrikFehrenbach/h1-brain (picked) GraphQL surface https://graphql.main.hackerone.com/graphql
- KEV tooling https://github.com/synfinner/KEVin https://github.com/amacready/kev-analyzer https://github.com/cisagov/cyhy-kevsync https://github.com/hahwul/kev.cr https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json feed itself
- OSV rate-limit evidence https://api.osv.dev/v1/querybatch https://api.osv.dev/v1/vulns/ https://github.com/google/osv.dev/issues/466 /issues/6264
- commercial flagged vendor-published https://github.com/vulncheck-oss/mcp
- sqlmap curiosity lead https://github.com/drcrypterdotru/sqlmap-skynet
- Bugcrowd program monitor https://github.com/bbradar-io/bbradar.io

## Frameworks meta-study
- https://github.com/vxcontrol/pentagi · PentAGI verified org · release v2.2.0 at https://github.com/vxcontrol/pentagi/releases/tag/v2.2.0
- CAI correction history covers both https://github.com/AnchorSecurityInc/cai (name found stale in web copy, attribution corrected in synthesis) and current home details logged in notes/frameworks/f1-agentic-pentest-meta-study.md
- https://github.com/aliasrobotics/cai separate project disambiguated during correction pass
- usestrix sighting https://github.com/usestrix/strix/releases/tag/v1.8.0
- KeygraphHQ shannon release noted https://github.com/KeygraphHQ/shannon/releases
- https://www.exploitportal.com/exploit/9241 supporting exploit-db context row

## Harness hardening
- sandboxing analysis https://github.com/acumenix/hazmat-sandbox-withrules Seatbelt references https://github.com/mkke/seatbelt Darwin regressions https://github.com/itchio/itch issues and anthropics/claude-code issue 49820 both cited in o1 · apple/containerization issue 737 clarity thread https://github.com/apple/containerization/issues/737 containerization repo https://github.com/apple/containerization
- Lima releases https://github.com/lima-vm/lima/releases tag v2.3.0 at https://github.com/lima-vm/lima/releases/tag/v2.3.0
- Claude Code repo https://github.com/anthropics/claude-code hooks-guide and sandboxing docs at code.claude.com cited throughout o1
- seatbelt macOS deep read https://github.com/kainkalju/analysis/blob/main/macos-seatbelt.md
- Invariant Labs incident index https://github.com/invariantlabs-ai/mcp-injection-experiments

## Auth0 OIDC class catalogue citations
- jwt_tool https://github.com/ticarpi/jwt_tool
- SAML Raider https://github.com/PortSwigger/saml-raider
- Burp JWT Editor BApp BApp Store version log cited in o2 body
- audience confusion five-source chain CVE-2025-62610 https://nvd.nist.gov/vuln/detail/cve-2025-62610 obot GHSA-xwmw-prc4-v3cr https://github.com/obot-platform/obot/security/advisories/GHSA-xwmw-prc4-v3cr better-auth GHSA-p2fr-6hmx-4528 https://github.com/better-auth/better-auth/security/advisories/GHSA-p2fr-6hmx-4528 authlib GHSA-fch4-3c6x-j4gc https://github.com/authlib/authlib/security/advisories/GHSA-fch4-3c6x-j4gc reporter writeup https://theinjection.dev/items/aws-api-mcp-server-oauth-audience-bypass/
- nextjs-auth0 session leak CACHE-01 anchor https://github.com/auth0/nextjs-auth0/issues/2100 advisory surface https://github.com/auth0/nextjs-auth0/security/advisories out-of-scope reference https://github.com/auth0/passport-wsfed-saml2
- graphql advisory-tracking convention https://github.com/en/graphql/reference/security/advisories
- additional class-row citations including ruby-saml advisories, KEV inventory, Sygnia OKTA incident-response distinction and remaining rows are listed inline inside notes/ops/o2-auth0-oidc-blueprint.md and notes/ops/o2-gaps-addendum.md rather than duplicated here

## Person and company
- Tej Redkar LinkedIn profile viewed as CEO signal https://www.linkedin.com/in/tejaswiredkar (corporate due-diligence only)
- sgarver fork artifact noted during set-b sweeps https://github.com/sgarver/9d7348e0aeba4020dd6a1e7715036649
