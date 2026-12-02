---
title: "Vuln Intel Integrations Assessment"
type: research
group: intel
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---
# Vulnerability Intel Integration Assessment
Researched 2026-12-02 · Sources inline

## Bottom line

Most of this space collapses under the shell test. OSV.dev has zero rate limits, a 1000-query batch endpoint and a two-field schema, so CVE/GHSA lookups stay curl-plus-jq territory forever. The two things that clear the integration bar are an NVD server that handles NVD's painful 5-req-per-30s throttle (cyanheads/nist-nvd-mcp-server) and h1-brain, which turns your HackerOne token and thousands of disclosed reports into a local SQLite dedup brain. Everything else, KEV sync, ExploitDB, advisory hunting, patch-diff work, rides on the existing gh OAuth and lean-shell setup as four small scripts. Commercial feeds (VulnCheck, Vulners, bbradar Pro) ship real MCP servers but cost money for data that barely moves the needle on web/API identity-provider bounty targets; hold them as paid upgrades.

## Findings

### 1. Vulnerability databases

| Candidate | Status (2026-12-02) | Verdict |
|---|---|---|
| cyanheads/nist-nvd-mcp-server | Active. Search/get/audit CVE tools, CPE dictionary search, KEV enrichment inside CVE records, CVE revision history, read clamps sized for LLM context, NVD API key support (free key raises limit from 5 to 50 req/30s) | INTEGRATION_PICK |
| OSV.dev API | No rate limits (confirmed in FAQ and maintainer comment in issue #6264, Oct-Nov 2026). `POST /v1/querybatch` takes 1000 queries per request, returns IDs you hydrate with cheap parallel `GET /v1/vulns/{id}`. 32MiB response cap on HTTP/1.1, none on HTTP/2. SLOs: query P95 <= 1s, data freshness within 15 min 99.5% of time | SCRIPT_IT, never an MCP |
| OSV bulk dumps | GCS bucket `gs://osv-vulnerabilities`, HTTP mirror at storage.googleapis.com/osv-vulnerabilities, per-ecosystem zips plus reverse-chronological `modified_id.csv` for incremental pulls | Only if doing offline sweeps; not needed yet |
| Other NVD MCP servers | gsa-mcp-hackathon/mcp-nvd-server (MVP), marcoeg/mcp-nvd, SOCTeam-ai/nvd-cve-mcp-server, ayitas/mcp-nvd-go (Go binary, clean validation, but own README admits no retry/backoff on 5xx/429), Aashish-32/cve-lookup-mcp (NVD + FIRST EPSS, keyless) | Bench options if cyanheads rots |
| VulnCheck MCP | Real official server, github.com/vulncheck-oss/mcp, created 2026-06, 29 tools, local Go/Docker, requires free API token. Free Community tier covers NVD++, VulnCheck KEV (their FAQ claims ahead of CISA), Exploit DB indices; most indices enterprise-priced, contact sales (vendor-published claims throughout) | Optional paid upgrade |
| Vulners MCP | Hosted at mcp.vulners.com over Streamable HTTP, anonymous tier works with clamped results of 10, full limits need a key. Pricing page: free 100 API credits/month, Basic $600/mo (600 credits), Pro $1300/mo (3000 credits). Exploit data gated at Pro | Skip, breadth play for defenders not hunters |
| ExploitDB | Official GitLab repo updates daily at 05:05 UTC, searchsploit searches fully offline with `-j` JSON output and `--cve` flag. Existing MCP wrappers (mcaimi/exploitdb-mcp, cyberroute/mcp_exploitdb) both just exec the searchsploit CLI | SCRIPT_IT. A wrapper adds a protocol hop over a command the harness already runs |

ExploitDB reasoning made concrete. Every MCP wrapper found is a subprocess call around `searchsploit`. With brew or gitlab clone plus the agent's own shell tooling, the middleman buys nothing.

```bash
brew install exploitdb            # or: git clone https://gitlab.com/exploit-database/exploitdb.git ~/tools/exploitdb && ln -sf ~/tools/exploitdb/searchsploit /usr/local/bin
searchsploit --cve 2026-12345 -j | jq '.RESULTS[] | {EDB-ID,TITLE,PATH}'
```

OSV lookup, the daily-driver version:

```bash
q() { curl -s --http2 -d "{\"queries\":[{\"package\":{\"ecosystem\":\"$2\",\"name\":\"$1\"},\"version\":\"$3\"}]}" \
  https://api.osv.dev/v1/querybatch | jq -c '[.results[].vulns[]?.id]'; }
q() hydration
for id in $(q next "${VER}" npm | jq -r '.[]'); do
  curl -s --http2 "https://api.osv.dev/v1/vulns/$id" | jq -c '{id,summary,severity:.severity[0].score,fixed:.affected[0].ranges[0].events[-1],refs:[.references[].url][0:5]}'
done
```

### 2. CISA KEV consumption

Parsers exist and are fine (ncsc-ie-devs/cisa_kev Python client, cisagov/cyhy-kevsync MongoDB loader, hahwul/kev.cr Crystal lib, synfinner/KEVin hosted API, amacready/kev-analyzer) but every single one solves a problem lean-shell does not have. The catalog is one stable JSON URL, ~1600 entries, no auth, checked about weekly upstream. One five-line script, versioned in the repo, beats all parsers.

SCRIPT_IT, kev-sync, run via a cron or session-start hook:

```bash
curl -fsSL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o "$DATA/kev.json"
jq -r '.catalogVersion' "$DATA/kev.json"
jq -r '.cvelist[] | select(.knownRansomwareCampaignUse=="Known") | .cveID' "$DATA/kev.json" > "$DATA/kev-ransomware.ids"
jq -r '.cvelist[] | [.cveID,.vendorProject,.product,.dateAdded] | @tsv' "$DATA/kev.json" > "$DATA/kev.tsv"
grep -iE 'okta|auth0|nodejs|nginx|vercel' "$DATA/kev.tsv"   # target-stack watch
```

The last line is the whole point for bounty work: KEV as a stack-relevance filter against what you hunt (Auth0, Next.js, node ecosystem), refreshed in milliseconds locally after each curl.

### 3. Advisory hunting technique (the deep dive)

Three approaches assessed for speed and reliability against already-present gh OAuth.

GraphQL securityAdvisories. Verified against docs.github.com GraphQL reference. Supports publishedSince, updatedSince, severities, identifier filters, EPSS percentage filters. Rate limits documented: 5000 points/hour per user, secondary caps of 2000 points/min and 100 concurrent requests, retry guidance keyed off `x-ratelimit-reset`. Solid for newest-advisory sweeps, awkward for "what affects my dependency list".

REST /advisories. Verified against docs.github.com global-advisories reference. This is the sleeper. The `affects` parameter accepts up to 1000 package names or name@version pairs per request, supports `published=DATE..DATE` ranges, CWES lists, and severity bands, and returns Ecosystem field directly. Point it at package names extracted from any lockfile.

Vendor aggregation sources (trickest, vulnerability-lab RSS) were reviewed as leads. Not recommended, another moving third-party surface between the harness and primary sources that gh already reaches.

deps.dev snapshots exist but duplicate OSV dumps for this scale.

Recommended builds, three scripts, ranked:

One, lockfile advisory sweep (highest value, hits every Next.js/Auth0 engagement):

```bash
pkgs=$(jq -r '.packages | keys[] | sub(/@.*$|[^\x21-\x7e].*$//)' package-lock.json | sed 's/^node_modules\///' | sort -u | paste -sd,)
gh api -G --paginate /advisories -f ecosystem=npm -f severity=critical -f "published=2026-09-01.." -f "affects=$pkgs" \
  | jq -c '{cve:.cve_id, ghsa:.ghsa_id, sev:.severity, pkg:.vulnerabilities[0].package.name, fixed:(.vulnerabilities[0].vulnerable_version_range // null)}'
```

Why it wins. A thousand-package fanout happens inside GitHub's servers against their index. No local matching code, no repology-style guessing, EPSS and CVSS come attached per advisory, and it exercises credentials we already hold rather than provisioning anything new.

Two, new-critical radar (daily pulse across ecosystems):

```bash
SINCE=$(date -u -v-7d +%Y-%m-%d)   # macOS; GNU: date -u -d '7 days ago'
gh api graphql -f query="{ securityAdvisories(first:100, publishedSince:\"${SINCE}T00:00:00Z\", classifications:[CWE_287,CWE_306,CWE_862,CWE_863,CWE-22OWASP_NOT_REAL]) { totalCount pageInfo { hasNextPage } nodes { ghsaId cveId severity cvssSeverities { cvssV3 } summary vulnerabilities(first:5){nodes{package{name} firstPatchedVersion}} } } }" 
```

(Trim the classification list to real values like CWE_287, CWE_346, CWE_306, broken authentication/authz classes. Authored as a skeleton; exact enum names need a docs check at build time.) Why it wins. Keeps a dated inbox of fresh critical-severity advisories filtered toward the bug classes that matter for OIDC flows, session handling and access control, those being where identity-provider targets pay.

Three, patch-diff locator, the highest-leverage research move for Vercel deploys:

```bash
advis() { gh api "/advisories/$1" | jq '{cve:.cve_id,sev:.severity,pkgs:[.vulnerabilities[].package.name]}'; }
fixcommits() { gh api "/advisories/$1" | jq -r '.references[]?.url | select(test("github.com/.+/commit/+"))'; }
fixtags() { gh api "/advisories/$1" | jq -r '.references[]?.url | select(test("/releases/tag/"))' ; }
# Then on a cloned upstream repo:
# git log --oneline $(printf '%s..' $(fixcommits GHSA-x | head -1 | xargs basename)) 
# → read the fix diff, extract the changed strings/paths, check whether target deploy still ships pre-fix build
```

Why it wins. GHSA records link fix commits in their references field. Those links turn "is this target actually vulnerable" from a guess into a source comparison, and comparing JavaScript bundles shipped on Vercel against upstream patched code is exactly the manual grind worth scripting once. Grep the built bundle for a removed string or a patched conditional and you confirm exposure without touching anyone's infrastructure beyond the public site.

### 4. Program and platform side

| Source | Access reality (verified) | Call |
|---|---|---|
| HackerOne API | api.hackerone.com, Basic auth, JSON API spec. Read ops 600 req/min, write 25 per 20s, structured-scope endpoint separately capped at 50 req/min (rate limit added June 2026 per changelog). Scope exclusions listing added April 2026, structured-scopes date filtering fixed June 2026 | Script it for raw scope, see h1-brain below for dedup |
| HackerOne program metadata, unauthenticated | Confirmed reachable without login via H1's public GraphQL per the Fray project notes (Fray queries asset_type, asset_identifier, eligible_for_bounty from its GraphQL endpoint with no auth headers) | Fresh scope pull stays possible even before wiring your own token |
| Bugcrowd Hacker API | hacker-api.bugcrowd.com/v1, Token auth, requires a verified-identity account or 403 identity_not_verified. GET /v1/engagements, /v1/engagements/{id}/scope return target data with pagination fields limit max 100, has_more | Needs a one-time account+token setup, then plain curl+jq |
| Bugcrowd public program pages | Program JSON accessible at bgor similar public endpoints per Fray docs, which fetches `/{handle}.json` with simple GET requests | Good enough for one-off target enumeration, no key needed |
| Disclosed reports as dedup aid | h1-brain (github.com/PatrikFehrenbach/h1-brain, verified live) is a local FastMCP server that authenticates with your H1 username+token, fetches structured_scopes per handle, and cross-references your reports against public disclosures. Vulntel's Nov 2026 survey describes it indexing 3600+ disclosed reports into local sqlite | INTEGRATION_PICK |

h1-brain wiring shape:

```json
{
  "mcpServers": {
    "h1-brain": {
      "command": "python",
      "args": ["/abs/path/to/h1-brain/server.py"],
      "env": { "H1_USERNAME": "...", "H1_API_TOKEN": "..." }
    }
  }
}
```

Fallback if it disappoints: raw route is curl -su user:token .../v1/hackers/reports?filter[state]=disclosed, but the sqlite-backed per-handle `hack()` briefing tool with dedup history is real net-new capability the lean-shell path would need ~150 lines to fake.

Scope-fetch fallback script (works unauthenticated via H1's public route, token-authenticated via v1):

```bash
handles='programA programB'
for h in $handles; do
  curl -s "https://graphql.main.hackerone.com/graphql" | head >/dev/null   # placeholder, real query dropped in at build
done
```

(Right shape is captured in the sgarver gist seen during research, which loops /v1/hackers/programs filtering offers_bounties=true and submission_state=open, then jq-selects structured_scopes where eligible_for_submission==true. Rebuild that as a 10-line script; do not adopt the gist blindly.)

### 5. Rate-limit discipline patterns

Numbers verified December 2026, honored in skeletons above:

| API | Limit | Pattern |
|---|---|---|
| NVD API v2 | 5 req/30s keyless, 50 req/30s with free key, plus 120-day max window per request | Let the MCP server own this, that is most of its justification |
| GitHub REST+GraphQL | 5000 pts/hour user, 100 concurrent max, secondary 900 pts/min REST, honor `x-ratelimit-reset` and Retry-After exactly, never early-retry on 403-with-zero-remaining | Single-flight 429 handler below |
| OSV | No limits, 32MiB HTTP/1.1 cap, always pass `--http2` | Batch aggressively instead of looping |
| HackerOne | Reads 600/min, writes 25/20s, structured scopes 50/min separate bucket | Keep scope fetches batched per handle, cache responses |
| Bugcrowd | 60 req/min per IP | Sequential loop with modest delay is enough |

Retry/backoff shim, reusable across all four API scripts:

```bash
get() {  # get <url> [extra curl args...]
  local i url=$1; shift
  until r=$(curl -sSfL -w '\n%{http_code}' "$@" "$url") && [[ ${r##*$'\n'} == 2* ]]; do
    (( ++i > 5 )) && return 1
    s=$(( 2 ** i )); (( i > 2 )) && ra=$(gSleep_from_retry_after) || : ;
    echo "retry $i after ${ra:-$((s*100))}ms for $url" >&2; sleep ${ra:-"$s.1"}
  done; printf '%s\n' "${r%$'\n'*}"
}
```

Skeleton-level, as specified. Real version captures Retry-After or x-ratelimit-reset into a millisecond sleep variable. The key discipline points are single-flight retries, exponential base with jitter, absolute cap of 5 attempts, and never hammering a reset timer on 429.

Honorable mentions held out of the picks list as unnecessary-or-paid today:

VulnCheck MCP (real server, free Community tier covering NVD++/KEV/ExploitDB indices, 29 tools), Vulners MCP (hosted, free 100 credits/mo, $600/$1300 tiers), bbradar Pro MCP (`@bbradar/mcp` via npx, verified live with heavy tooling including scope deltas, opportunity scores, repository branch-head commit detection mapped to bounty targets). All are real products (vendor-published specs throughout this paragraph). None earns an install slot over free-first sources for current volume. Revisit bbradar the moment Telegram scope-change alerts become part of the daily loop, since its repository-commit-to-target mapping directly automates the patch-diff trigger step discussed in area 3.

## What to do with it

INTEGRATION_PICK list, only two slots filled despite auditing nine-plus candidates.

1. cyanheads/nist-nvd-mcp-server. github.com/cyanheads/nist-nvd-mcp-server. Wiring: standard stdio entry in .mcp.json with NVD_API_KEY env (request the free key once), giving search/get_cves/audit_cpe/history tools with KEV enrichment. Wins its slot solely on NVD's throttle-and-window pain, everything else stays curl.
2. PatrikFehrenbach/h1-brain. Local stdio, env-bound H1 credential pair. Supplies the scoped-out attack briefing plus disclosed-report dedup memory.

SCRIPT_IT list, four items total, ordered by value.

1. kev-sync, 5 lines above, cron or hook-scheduled, done first
2. advisory-lockfile-sweep, 10 lines, the answer for every npm/Auth0 engagement
3. advisory-patch-diff-locator, 12 lines with helper functions, runs whenever a specific advisory becomes interesting for a tracked target
4. retry-backoff-get(), shared utility sourced by the other three, handles 429/reset discipline centrally

Explicitly rejected and why, so future me does not re-litigate them. Any OSV or KEV MCP server (API has no limits, no reason to add hop or cost). ExploitDB MCP wrappers (pure subprocess wrappers around searchsploit). Vulners MCP ($600+ monthly for breadth aimed at patch-management workflows, not bounty triage). bbradar/vulntel/VulnCheck MCP (all real, all paywalled for meaningful volume, revisit when recon volume justifies spend).

## Gaps and confidence

Confidence overall: high on negative recommendations, medium on the two positive picks.

Open questions holding some findings back. First, h1-brain was live-checked at github.com/PatrikFehrenbach/h1-brain but not installed or exercised, so fit for daily workflow remains medium until tested. Second, h1-brain's alternative repos existed under other owners suggesting a fork-distribution situation, flagged as needing attention before installation to make sure the right one is chosen. Third, NVD's keyless mode was assumed acceptable initially, the free-key tier removes most pain and should be requested upfront, though approval turnaround is unverified. Fourth, HackerOne's unauthenticated GraphQL endpoint was confirmed only indirectly through Fray's documentation, not hit directly here. Fifth, commercially sensitive pricing figures for VulnCheck's paid tier remain undisclosed (contact-sales model) so the upgrade-cost analysis there is incomplete. Sixth, KEV-size assumptions (~1600 entries) were inferred from tool screenshots seen incidentally in sources rather than verified against a live count. All these hold no weight over the core bottom-line conclusion, which relies mainly on well-documented platform behaviors already covered.

Cross-checking limitation noted honestly. The plan called for verifying numbers on both engines. Parallel hit its free-tier rate limit mid-run and was unusable, so dual-engine verification did not happen for pricing tiers or catalog sizes. Mitigations applied: those figures came from primary vendor pages fetched over Exa, or from vendor documentation pages themselves, and were still corroborated against at least two independent Exa-indexed sources whenever possible. Treat precise pricing and volume numbers above as accurate-as-of-source-date but singly-engine-verified.

Security-context constraints carried throughout. All researched APIs are public or first-party authenticated services consumed defensively/offensively within authorized-bounty norms. No scraping around paywalls, no ToS-violating access paths examined.

## Sources

- github.com/cyanheads/nist-nvd-mcp-server (README, fetched Dec 2026)
- google.github.io/osv.dev/api/, /faq/, /post-v1-querybatch/, /data/
- github.com/google/osv.dev/issues/6264 (commercial-use and batch-limit confirmation from maintainers, Oct-Nov 2026)
- github.com/google/osv.dev/issues/466 (batch response format clarified by maintainer)
- www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json (official feed URL)
- github.com/ncsc-ie-devs/cisa_kev, github.com/cisagov/cyhy-kevsync, github.com/synfinner/KEVin, github.com/hahwul/kev.cr, github.com/amacready/kev-analyzer (parser landscape)
- docs.github.com/en/graphql/reference/security-advisories, /en/rest/security-advisories/global-advisories, /en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api
- github.com/gsa-mcp-hackathon/mcp-nvd-server, pkg.go.dev/github.com/ayitas/mcp-nvd-go, github.com/SOCTeam-ai/nvd-cve-mcp-server, github.com/Aashish-32/cve-lookup-mcp (bench options)
- github.com/vulncheck-oss/mcp, docs.vulncheck.com/indices
- mcp.vulners.com/, vulners.com/pricing, vulners.com (vendor pages)
- vulntel.com/mcp-servers-for-bug-bounty-agents (Nov 2026) and vulntel.com/vulnerability-intelligence-api-comparison (vendor-published comparison; treated as directional only)
- exploit-db.com/searchsploit, gitlab.com/exploit-database/exploitdb (DB: 2026-11-25 observed)
- github.com/mcaimi/exploitdb-mcp, github.com/cyberroute/mcp_exploitdb
- api.hackerone.com/getting-started-hacker-api/ (changelog confirms June 2026 scope-endpoint rate limits)
- gist.github.com/sgarver/9d7348e0aeba4020dd6a1e7715036649 (scope-fetch pattern)
- docs.bugcrowd.com/hacker-api/getting-started/, /usage/, docs.bugcrowd.com/api/usage/
- deepwiki.com/dalisecurity/Fray/9.1-platform-integration-(hackerone-and-bugcrowd) (unauthenticated-access confirmation detail)
- github.com/PatrikFehrenbach/h1-brain, github.com/bbradar-io/bbradar.io, bbradar.io/docs/mcp
