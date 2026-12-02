---
title: "Auth0 OIDC Hunting Blueprint"
type: research
group: ops
run: 2026-12-02-cyber-agent-arsenal
created: 2026-12-02
---

# Auth0 / OIDC Target Blueprint

All claims were checked against live web sources on 2026-12-02. Version-sensitive items carry dates. Anything not backed by a fetched source is marked UNVERIFIED. George, read your local t2d catalog first (`data/programs.tsv`, Auth0 row). Your local entry may hold fresher scope notes than anything public, and it overrides this file wherever they disagree.

## Scoping verified

### CONFIRMED-ACTIVE on 2026-12-02

**Auth0 by Okta, public bug bounty on Bugcrowd, paying right now.**

- Program page https://bugcrowd.com/engagements/auth0-okta (announcements tab last updated 2026-10-08)
- Launched 2024-04-29. Testing period ongoing. Status In progress. Safe harbor declared. Scope rating 4 of 4. Expedited triage.
- Bounties $100 to $50,000, tiered tables. Tier 1 targets pay most, SDK targets cap lower. Third-party tracker huntdeck.io reported roughly $1.2M total paid, average near $9.4k, and a $50,000 critical awarded on auth0.com dated 2026-11-10. Treat those as indicators, not platform-official figures.
- CrowdStream on the program page shows P1 acceptances on auth0.com and auth0.net throughout October and November 2026, plus accepts on several SDK targets between August and November 2026. The money flows today.
- Triager alias yuzu posts announcements there. Read them before hunting. They say what gets rewarded.

**Two claimable surfaces exist today. This settles the tenant-vs-core-platform question decisively.**

1. Core platform assets, 26 in-scope items (cross-checked across tracker snapshots dated 2026-11-29 and 2026-12-02):
   auth0.com, auth0.net, jwt.io, openidconnect.net, samltool.io, webauthn.me, webtask.run,
   marketplace.auth0.com, the FGA stack (api.us1.fga.dev, customers.us1.fga.dev, dashboard.fga.dev, play.fga.dev),
   Guardian Android and iOS apps, MFA Integrations, and nine SDK repos:
   Auth0.Net, auth0-java, auth0-php, auth0-spa-js, auth0.js, lock, nextjs-auth0, react-native-auth0.
2. A dedicated bounty sandbox tenant, `*.cic-bug-bounty.auth0app.com`, plus config.cic-bug-bounty.auth0app.com and manage.cic-bug-bounty.auth0app.com listed individually. This is a playground tenant provisioned for exactly this program where tenant-side flows, Management API behavior, enterprise connections and dashboard logic can be exercised end to end against targets we are authorized to hit hard.

So tenant-side hunting IS available legitimately, but only on the program sandbox tenant. Customer production tenants are not open season.

**Explicitly OUT OF SCOPE, confirmed live:** manage.auth0.com, accounts.auth0.com, auth0.auth0.com, community.auth0.com, support.auth0.com including /tickets/new, Auth0 Docs including quickstarts, goextend.io, phenix.rocks, sharelock.io, github.com/auth0/passport-wsfed-saml2. Testing other customers' tenants without arrangement violates program terms even if nothing breaks. UNVERIFIED whether an exception route exists for customer-tenant triage; ask inside the program before assuming one does.

**Rules of engagement that constrain automation (announcements dated 2026-06-26, re-affirmed 2026-10-08):**

- Maximum 5 requests per second for automated tools, Burp Intruder included. Blunt automated scanning and DoS attempts risk immediate program ban.
- Only complete proof-of-concept demonstrations count. Purely theoretical submissions are ruled out.
- Double-dipping on known issues excluded.
- Excluded finding types shape our plan directly: Customize Login Page XSS out (we do not chase it), GitHub Actions vulnerabilities out, race conditions allowing limit bypass out, Host Header Redirect without user impact out, plain 404 pages or fingerprint banners out.
- Expected report format: Description, Business Impact, Working PoC, Discoverability, Exploitability.

**High-yield guidance pinned by the program itself.**

The multiplier bonus announcement published 2026-04-08 named valid submission categories in exact language. Brand Customization on emails: cross-tenant access of email templates, reading or modifying sensitive server-side files through email template customizations, privilege escalation in viewing and editing email templates, and bypassing the Liquid template escaping functions to execute code either on the Auth0 server or against another user. Enterprise connections: authentication bypass involving the enterprise connector identity providers, referencing auth0.com/docs/authenticate/identity-providers/enterprise-identity-providers. Multipliers ran P1 3x during the April 9 to May 9 2026 window. The window expired but those categories remain the clearest public statement of where accepted reports concentrate. Treat them as priority lanes one and two against the sandbox tenant and core web assets respectively.

### Historical timeline, correctly anchored

- Private Bugcrowd program announced 2019-10-01, launch post https://auth0.com/blog/auth0-launches-bug-bounty-program/
- Okta acquired Auth0 in May 2021. Okta stated Auth0 moved from private pilot into Okta public bug bounty programs, article dated 2024-10-31 at https://sec.okta.com/articles/cisasecurebydesign1/. Engagement start date 2024-04-29 on the current listing is the official marker.
- Okta runs a separate Bugcrowd engagement at https://bugcrowd.com/engagements/okta (launched 2016-11-16). General Okta findings route there, not to the Auth0 program. Third-party services not owned by Okta are ineligible under both.
- Coordinated disclosure without bounty remains open via psirt@okta.com using the PGP key referenced from okta.com/vulnerability-reporting-policy/okta-pgp-key/. security.txt at https://auth0.com/.well-known/security.txt lists both channels and expires 2028-01-01.

### DISCONTINUED / record set straight

- There is NO HackerOne-based Okta or Auth0 bug bounty paying anything. Both reward programs run exclusively on Bugcrowd. The Okta H1 presence is a response-policy page pointing reporters elsewhere, https://hackerone.com/okta fetched live today. Do not burn time hunting H1 listings expecting Auth0 payouts there.
- The old standalone Auth0 hall-of-fame concept predating Bugcrowd no longer exists as a separate destination. The live artifact today is the Hall of Fame tab inside the Bugcrowd engagement listing contributor names.
- UNVERIFIED speculation about any SSO Disclosure Hub style centralized entity beyond trust.okta.com and the two Bugcrowd engagements found no supporting evidence in searches run today. Treat that question as closed rather than lingering.
- Sygnia's Okta coverage was checked live (sygnia.co blog index, GitHub org github.com/SygniaLabs, advisories). It consists of incident-response material such as the LAPSUS$ advisory dated 2022-03-22 at sygnia.co/threat-reports-and-advisories/okta-breach-advisory/ and threat reporting like the 2025 field report dated 2025-02-02, not vulnerability-discovery publications against Okta protocol implementations. Fine as context, useless as class-citation source. Noted honestly and closed.

Adjacent-hunting note: many other bounty programs expose surfaces built with nextjs-auth0, passport strategies, authlib, pyjwt, python-jose, ruby-saml, omniauth-saml. Every class row below cites sources spanning those libraries too, so the same blueprint works when hunting implementation bugs in adjacent programs using these dependencies without touching Auth0 properties at all.

## Toolkit shortlist

Each item was checked live against its repo or store page on 2026-12-02. Claims come from fetched release notes and store pages rather than memory alone. One honest caveat applies stack-wide: feature lists sell better than they perform under adversarial edge cases, so validate each capability locally before relying on it in the field.

| Tool | Live status on 2026-12-02 | Why it earns a slot |
|---|---|---|
| ticarpi/jwt_tool | github.com/ticarpi/jwt_tool, 6831 stars, 828 forks, releases v2.2.7 and v2.3.0 visible; v2.2.7 fixed Python 3.12 support and added sqlmap-style request import `-r`; development pace slow but project alive | Default JWT testing shell. Playbook scan covers alg none (CVE-2015-2951), RS256 vs HS256 confusion (CVE-2016-10555), embedded-JWK key injection (CVE-2018-0114), blank password keys (CVE-2019-20933/CVE-2020-28637), null signature (CVE-2020-28042) and ECDSA psychic signature (CVE-2022-21449), all named explicitly in the README. Algorithm-confusion support here is first-class and CVE-specific rather than a README checkbox. Built-in rate limiting flags `-rt` align with the 5 rps program cap |
| Burp Suite Professional + JWT Editor BApp | Store page portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd shows v2.6.2, updated 2026-09-07; changelog tag 2.6.2 dated 2026-09-04 cites handling Windows line separators within the key confusion attack | JWS/JWE editing, signing, verification, decryption, RSA/HMAC key generation and import-export, Collaborator-based jku/x5u remote-JWKS probes, weak HMAC secret brute force, signature stripping. Actively maintained with fixes tracking fresh real-world confusion variants through 2026. Requires Burp Pro tier for Scanner insertion points and Collaborator features |
| SAML Raider BApp | Store page portswigger.net/bappstore/c61cfa893bb14db4b01775554f7b802e shows v2.5.2, updated 2026-02-24; source at github.com/PortSwigger/saml-raider | Core SAML kit and direct fit for the enterprise-connections priority lane. Signs spoofed assertions, removes signatures, runs eight common XSW attack shapes automatically, edits AttributeStatement fields like NameID values, handles POST/Redirect/SOAP bindings, manages X509 certs and chains including self-signed clones. Exactly what the parser-differential classes need in interactive form |
| JWT Scanner BApp | Store page portswigger.net/bappstore/be6af6a556df4423846b25080dbde88c shows v2.2.0, updated 2026-11-19 | Automated JWT issue detection over selected requests, includes alg none, CVE-2022-21449, key injection, exposed public keys, algorithm confusion modes. Younger than jwt_tool, handy for quick triage sweeps inside Burp flows. Treat results as leads, not verdicts, until replayed manually |

Supporting utilities filling single niches, assessed honestly:

- TOTP work uses `oathtool` or Python `pyotp` inside probe scripts for enrollment edge cases such as clock skew windows and malformed seed rejection. Both are stable enough that verifier batteries wrap them rather than install GUI tools. Precise upstream maintenance status left intentionally UNVERIFIED today since functionality has been stable for years.
- PKCE downgrade testing stays manual. The advisories cited in row PC-01 show exactly why: crafting authorize requests with omitted challenge parameters, stripped verifiers, and plain-method downgrades needs only curl or scripted requests with exact parameter control that no polished middleman tool currently beats. Honest assessment: handcrafted scripts win this niche today.
- Postman collections help early shared-intuition building while exploring endpoint families on the sandbox tenant but become latency and consistency liabilities once systematic probing starts. Use briefly, graduate quickly into coded probe scripts.
- UNVERIFIED auto-everything extensions claiming fully automatic OAuth verdicts get skipped deliberately pending methodology writeups tying detections to responsibly disclosed cases. Verified-first discipline applies to tooling choices too.

## Public documented vuln class catalogue

Every row carries citations fetched live during this session. Each Class ID maps one-to-one onto a probe module key in the t2d-auth-hunter skill below. Anything shaky is flagged inline.

| Class ID | Class | What it is and why it pays | Cited public sources | Probe idea for scripting |
|---|---|---|---|---|
| AC-01 | JWT algorithm confusion RS256 vs HS256 | Token alg header flips to HS256 so the verifier accepts an HMAC forgery signed with issuer public JWK bytes treated as shared secret. Attacker knowing only public material forges arbitrary claims. Paid disclosed case July 2026 confirms category still pays today | PyJWT GHSA-xgmm-8j9v-c9wx / CVE-2026-48526 (2026-05-21). Authlib GHSA-7vr2-2fgp-9w7p / CVE-2026-114615 fixed 1.9.0 (2026-10-14), an incomplete-fix bypass of CVE-2024-37568, analysis at brickell-tech.com/blog/authlib-algorithm-confusion-incomplete-fix-cve-2026-114615. libjwt GHSA-q843-6q5f-w55g (2026-05-04). Keycloak GHSA-j97h-3f8r-mrjr (2026-06-26), federation user impersonation variant. h1.com/reports/3800870, $1337, high 7.7, disclosed 2026-07-22 | Fetch /.well-known/jwks.json from IdP domain. Re-sign captured token HS256 using pubkey PEM bytes as secret (jwt_tool -X k or Burp JWT Editor). Replay against userinfo or protected endpoint, diff versus baseline |
| AC-02 | jku/x5u header injection and embedded JWK abuse | Token header points verifier at attacker URL to fetch keys, or embeds attacker JWK. If server fetches unknown URLs or trusts embedded keys, forged tokens verify, and outbound fetches leak interaction evidence toward collaborator callbacks | jwt_tool README documents embedded-JWK CVE-2018-0114 attack mode among playbook scans, github.com/ticarpi/jwt_tool. PortSwigger JWT Editor store page cites Collaborator payload insertion within x5u or jku headers targeting servers loading remote JWKS references | Point jku/x5u at collaborator callback hosting valid JWKS matching expected kid. Sign self-keyed token with modified aud claim. Watch callback logs for fetch attempts, then observe whether tampered payload gets accepted |
| AC-03 | Weak-signature bypass family | Alg none, blank password keys, null signature, ECDSA psychic signature classes where verification shortcuts accept invalid or empty signatures. Classic CVE entries map cleanly onto jwt_tool modes, meaning thorough automated coverage already packaged | Same jwt_tool README enumerating exact coverage: CVE-2015-2951, CVE-2016-10555, CVE-2018-0114, CVE-2019-20933, CVE-2020-28637, CVE-2020-28042, CVE-2022-21449, verified listed plainly on README fetched today | Run battery mode by mode (-X n, -X b, -X N, -X p separately), capturing per-mode acceptance signals into structured logs distinguishing accepted-with-modified-subject versus rejected outcomes |
| PC-01 | PKCE downgrade or skip protection absence | Server accepts codes issued without challenge binding, or redeems codes without requiring verifier when originally bound. Enables injected-code replay once interception foothold exists. OAuth Security BCP mandates pairing check explicitly | authentik GHSA-fm34-v8xq-f2c3 (2023-11-21), verifier omission voids PKCE for public clients especially mobile apps. Follow-up GHSA-mrx3-gxjx-hjqj / CVE-2024-23647 (2024-01-29), removed-challenge downgrade re-enabling CSRF and code injection, quoting OAuth Security BCP requirement verbatim. Bounty narrative spanning one provider serving many brands published 2026-03-01 at blog.saleheddinetouil.tech/posts/bugbounty-missing-pkce-shared-oidc-provider describing sibling-client comparison method. Manual recipe at bugbountytips.org/tips/7BQ4RFFMEZX3 (2026-11-29) | Replay authorize request twice. Variant A strips challenge pair observing issuance anyway. Variant B keeps challenge then strips verifier at exchange. Diff both against S256-enforced reference client. Report configuration-gap framing honestly calibrated without inflated takeover claims, respecting ceiling honesty from cited bounty narrative |
| LIQ-01 | Email template Liquid escaping bypass plus cross-tenant template access | Program announcement lists valid categories word-for-word covering cross-tenant template access, sensitive file reach via customizations, template privilege escalation, and bypassing escaping functions yielding server-side impact. Direct official statement defines attack surface precisely where money concentrates | Program announcement 2026-04-08 at bugcrowd.com/engagements/auth0-okta quoting submission-category wording alongside enterprise identity providers docs pointer | Script walks every email-template endpoint comparing GET behavior across roles. Preview-send path tests benign double-brace markers checking escape preservation versus rendering versus variable clobbering. Diff admin versus lower-role endpoint responses flagging boundary anomalies for manual confirmation, sandbox-only strictly |
| ENTCONN-01 | Enterprise connection authentication bypass | Coordinator-multiplied hunt area described as authentication bypass involving enterprise connector identity providers, signaling actively paid categories concentrated around SAML/OIDC/AD-LDAP federation pathways. Identical shape earned Keycloak advisory classification describing impersonation of federated users linked to Identity Provider | Program announcement 2026-04-08 at bugcrowd.com/engagements/auth0-okta naming enterprise connector valid submission category with pointer to auth0.com/docs/authenticate/identity-providers/enterprise-identity-providers. Keycloak GHSA-j97h-3f8r-mrjr (2026-06-26) federation impersonation analogue establishing parallel real-world severity precedent, fetched today | Enumerate configured enterprise connection types via dashboard API reading-only first. Per enabled SAML connection attempt SP-initiated handshake captures probing ACS bindings systematically watching for missing Audience restriction checks, skipped InResponseTo validation, loose URI matching, NameID-format-permissive interpretation. A manual-plus-script hybrid fits best here, since interpretation matters more than automation speed |
| RR-01 | returnTo unsanitized query parameter injection plus reconstruction redirect flaws | SDK accepts returnTo values flowing unsanitized into authorization construction injecting unintended OAuth parameters, yielding tokens issued under unexpected parameters. Separately, path reconstruction produces browser-interpreted absolute or scheme-relative redirects post-login. Real researcher money flowed recently proving production-scale validity today | nextjs-auth0 GHSA-mr6f-h57v-rpj5 (2025-12-10) credited Joshua Rogers responsible discovery proving researcher pipeline active. Ancestor GHSA-2mqv-4j3r-vjvp / CVE-2021-43812 (2021-12-16) same-family origin. Newest cousin GHSA-5vvp-h2v6-59j6 / CVE-2026-107369 (2026-10-13), trust.okta.com/security-advisories/improper-validation-of-post-login-redirect-url-in-nextjs-auth0-cve-2026-107369 | Tamper callback requests injecting returnTo variants probing protocol-relative forms and encoded-separator patterns. Confirm Location-header differential observations passively zero-clickthrough honoring rules of engagement fully |
| XSW-01 | SAML signature wrapping parser differentials | Dual-parser implementations disagree over document structure letting attackers relocate signed elements preserving cryptographic validity while consumed-content swaps underneath, yielding login-as-anyone impacts across ecosystems year after year, most recently the twin same-day December 2025 advisories | ruby-saml GHSA-jw9c-mfg7-9rx2 (2024-09-10), XPath selector mismatch, reporter ahacker1 honored with retrospective context at github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials (2025-03-12) authored Peter Stockli explaining both exploits and GitLab exploit instance notification. GHSA-x4h9-gwv3-r4m4 plus GHSA-9v8j-x534-2fx3 (both 2025-12-08), libxml2 canonicalization digest bypass CVSS critical plus namespace-handling follow-up chain, introduced publicly as Void Canonicalization in portswigger.net/research/the-fragile-lock (2025-12-10) crediting Zakhar Fedotkin | Clone SAMLResponse fragments exercising eight classic XSW mutant shapes locally serialized through dual parsers detecting structural disagreement offline before sending anything, conserving rate budget, then replaying only promising variants toward the target |
| AUDCONF-01 | Audience validation confusion | Ambiguous audience-value semantics across federation flows let tokens minted for one API gain acceptance at another unintended resource sharing issuer domain, enabling lateral movement boundaries crossing unexpectedly. Institutional acknowledgment level strongest possible grounding short of direct vendor blog walkthrough | OpenID Foundation notice openid.net/notice-of-a-security-vulnerability (2025-02-25) assigning dual CVEs, CVE-2025-27370 OIDF private_key_jwt side plus CVE-2025-27371 RFC 7521/7523 client-auth assertion side, quoting ambiguities in audience values of JWTs sent to authorization servers, corrective actions incorporated across specifications, certification-test updates underway impacting downstream implementers industry-wide | Capture issued id_tokens paired alongside access_tokens maintaining correspondence tables per flow run. Replay each token against the enumerated secondary API audience endpoints, recording which acceptances matched and which crossed audience boundaries |
| CACHE-01 | Session-cookie CDN cache lookup exposure | Response caching path misses authenticated-context inclusion letting intermediary caches serve one user session data toward another requester, violating privacy isolation expectations, sometimes HIGH rated consequences demonstrated publicly already June 2025 with April 2026 followup fixing related variant, both times nextjs-auth0 territory again | GHSA-f3fg-mf2q-fj3f, CDN Caching of Session Cookies, HIGH severity (2025-06-04). GHSA-xq8m-7c5p-c2r6, Improper Proxy Cache Lookup, Moderate (2026-04-17). Both listed live today at github.com/auth0/nextjs-auth0/security/advisories page fetched this session | Baseline-fetch public-cacheable-looking URLs observing cache-header presence patterns under varied request ordering, attempting cross-account session-leak reproduction steps documented deterministically replayable |

UNVERIFIED-and-therefore-excluded candidates worth noting briefly here rather than pretending into rows: state-parameter login-CSRF end-to-end disclosed examples, refresh-token rotation gap findings beyond the vendor advisories already cited, and MFA/TOTP bypass classes specific to Guardian integrations. All plausible, none carrying citation quality bar met today. Gaps section below repeats this obligation explicitly.

### Dup-filter tradecraft feeding Triage stage design

Concrete evidence-backed pointers used at Triage stage later:

- HackerOne public disclosures searchable programmatically via API v1 endpoint GET api.hackerone.com/v1/hackers/hacktivity documented thoroughly, last revised 2026-09-23. Supports Lucene queryString filters: severity_rating, asset_type, substate, cwe, cve_ids, reporter, team, total_awarded_amount, disclosed_at, has_collaboration, disclosed. Example query pattern severity_rating:critical AND disclosed_at:>=2026-01-01 combined creatively with oauth oidc auth0 terms, page size up-to-100 pagination available giving machine-readable corpus power sufficient feeding dup-check reference databases straightforwardly thereafter.
- Bugcrowd CrowdStream tab upon each engagement surfaces accepted-submission metadata even while reports stay private nowadays, exposing target names priorities accept-dates regularly. Recent CrowdStream activity on auth0-okta showed accepts landing across many individual SDK repos, so breadth across targets pays here too.
- Aggregator trackers huntdeck.io bbscope.com bountytips.org bugrate offer third-party snapshots plus scope-change timelines useful for cross-checking freshness.
- Vuln-diff watching paid off three times over in ruby-saml alone: the September 2024 initial XSW fix, a March 2025 DOCTYPE-parser fix, then two same-day December 2025 fixes, each round a separate research team finding further bypasses behind earlier patches. The same pattern hit authlib: a June 2024 guard for CVE-2024-37568, then the October 2026 prefix-byte newline bypass CVE-2026-114615 (reported 2026-09-30, fixed 2026-10-14) in a package with roughly 103 million monthly downloads. Watch fix commits expecting sibling bugs nearby.

## Reproducible subagent blueprint: t2d-auth-hunter

This section is the build contract. Another coder picks it up tomorrow morning and implements it without asking questions. Read constraints first, then layout, then manifest format, then stage details, then success criteria. Where the spec says something must exist, it gets implemented even if the coder would personally design differently. Where latitude exists (helper internals, variable names), latitude is real.

### Position and non-goals

t2d-auth-hunter consumes rows from `data/programs.tsv` plus whatever machine-readable scope snapshot the o1 catalog agent produces. The o1 schema may still be in flux at build time, so the adapter parses defensively: unknown columns are ignored, missing optional columns degrade gracefully, and only three fields gate execution: `program_name`, `platform`, `program_url`. Everything else enhances but never blocks. This prevents Monday's build stalling on another agent's schema decisions.

Non-goals for v1: no automated submission to Bugcrowd or HackerOne, no scanner-style fuzzing that would breach the 5 rps cap, no testing outside confirmed scope entries. Output artifacts are reviewed by George before any submission. Automation assists a disciplined human; it never replaces judgment about what constitutes a legitimate finding worth filing.

### Skill directory layout

```
skills/t2d-auth-hunter/
├── SKILL.md                    # Human-facing description, trigger phrases, safety contract
├── adapters/
│   └── programs_tsv.py          # Loads data/programs.tsv rows defensively
├── probes/
│   ├── manifest.yaml            # Probe battery registry, one entry per Class ID
│   ├── ac_01_alg_confusion.py
│   ├── ac_02_jose_header_injection.py
│   ├── ac_03_weak_signature_bypass.py
│   ├── pc_01_pkce_downgrade.py
│   ├── liq_01_email_template_escaping.py
│   ├── entconn_01_enterprise_connection_bypass.py
│   ├── rr_01_redirect_uri_returnto_validation.py
│   ├── xsw_01_saml_signature_wrapping.py
│   ├── audconf_01_audience_confusion.py
│   └── cache_01_session_cache_exposure.py
└── state/
    └── runs/
        └── {YYYY-MM-DD}_{HH-MM}_{target_slug}/
            ├── run_context.json        # Frozen pre-launch snapshot of inputs
            ├── discovery.jsonl         # Enumerate-stage output, one record per line
            ├── probe_executions.ndjson # One record per probe attempt
            ├── findings.jsonl          # Triage-stage structured findings
            └── reports/
                └── {Class-ID}-{slug}.md  # Draft submissions ready for human review

#### Layout rule

One Class ID from the catalogue table equals one file in probes/. Probe module filenames use the lowercase snake_case form of their Class ID. This mapping is deliberate and must never drift; future classes get new IDs and new files, existing IDs are never renamed or merged.

### SKILL.md frontmatter contract

```yaml
name: t2d-auth-hunter
description: Orchestrates authorized identity-platform probing against OAuth/OIDC/SAML surfaces defined by the t2d program catalog. Consumes programs.tsv rows plus o1 scope snapshots, runs the ten-probe battery from manifest.yaml, emits findings and draft reports for human review before submission.
trigger_phrases:
  - "hunt auth"
  - "probe oauth"
  - "run oidc battery"
  - "scan identity targets"
tool_dependencies:
  - "python>=3.10"
  - "requests"
  - "pyjwt>=2.13"
  - "authlib>=1.9"
rate_limit_rps: 5
requires_program_row_match: true
```

`rate_limit_rps` becomes a global throttle imported by every probe module with no exceptions. Any probe needing higher throughput documents justification in its module docstring and gets operator approval before override, mirroring the Rules of Engagement announcement dated 2026-06-26 and re-affirmed 2026-10-08.

Version pins reflect the advisories cited in rows AC-01 (pyjwt fixed 2.13.0 for GHSA-xgmm-8j9v-c9wx, authlib fixed 1.9.0 for CVE-2026-114615). Pinning to those exact floors means our verification tooling itself carries the confusion fixes, so probe results are trustworthy rather than artifacts of a vulnerable local library.

### Probe manifest format

probes/manifest.yaml registers every battery entry. One row of the class catalogue above equals one manifest entry. Required fields per entry:

```yaml
- id: ac_01                    # Matches Class ID lowercased with underscores
  title: JWT algorithm confusion
  severity_expectation: high    # ceiling typically seen publicly, informs triage
  requires: [jwks_uri]          # discovery keys that must exist before run
  authority_urls:               # copied verbatim from catalogue citations
    - https://github.com/advisories/GHSA-xgmm-8j9v-c9wx
    - https://github.com/advisories/GHSA-7vr2-2fgp-9w7p
  false_positive_guardrails:
    - retry at 3 different timestamps to exclude transient cache state
    - confirm acceptance against a second protected endpoint before flagging
```

Every `authority_urls` list starts life as a verbatim copy of the corresponding table-row citations. During triage or maintenance these links get re-fetched; any dead link demotes the probe confidence score recorded in metrics until re-verified manually.

#### Manifest rule

The first ten shipped entries are exactly the ten Class IDs from the catalogue table. Nothing else ships in v1. New classes enter through new research notes appended to this blueprint first, then a manifest bump second, never straight into code.

### Stage 1. Scope gate

Inputs: one or more rows selected from data/programs.tsv; optional o1 scope snapshot JSON.

1. Load selected row(s) through adapters/programs_tsv.py.
2. Require `program_name`, `platform`, `program_url`. Abort with a readable error if missing.
3. If an o1 scope snapshot exists and contains asset lists for this program, load them into run_context under `scope_assets_in` and `scope_assets_out`.
4. Hardcode nothing Auth0-specific in this stage. The gate validates against whatever scope data exists and warns when a target host matches no listed entry. Warnings do not block runs against sandbox tenants since wildcard entries like *.cic-bug-bounty.auth0app.com must pattern-match correctly first; matching logic therefore supports leading-wildcard comparisons explicitly.
5. Write run_context.json containing row snapshot, scope snapshots if present, resolved target base URIs, UTC timestamps, and the skill version string before any network activity happens.

Abort conditions: missing required columns, unresolvable base URI after an operator confirmation prompt, or a scope snapshot marking every candidate host out-of-scope. Confirmation prompts happen at the terminal interactively; nothing is ever guessed silently. Confirm first, probe second. That single habit prevents every safe-harbor mistake this stage could make.

### Stage 2. Enumerate

Purpose: build a read-only knowledge base of endpoints and behaviors before any tampering begins.

Steps write discovery.jsonl records keyed by timestamp plus raw captures preserved intact:

1. GET {base}/.well-known/openid-configuration, persist parsed fields verbatim including grant_types_supported, code_challenge_methods_supported, token_endpoint_auth_methods_supported, response_modes_supported, and store the full original document body untouched for later diff reference.
2. GET jwks_uri discovered location similarly captured whole, preserving exact key orderings, kid values, alg hints, x5c contents, plus response headers etag cache-control max-age age factors freshness signals recorded plainly.
3. CORS fingerprint pass capturing Access-Control-Allow-Origin patterns, revealing permissive wildcards that inform later probe parameter adjustments.

4. SAML metadata capture attempt referencing discovery fields for enterprise connection endpoint candidates enumerated via dashboard API read-only responses, recording binding locations, artifact resolution services, single logout endpoints and audience restriction expectations, all catalogued verbatim untouched.

### Stage 3. Probe battery

Purpose: execute the ten-probe manifest against the enumerated target within rate limits, producing probe_executions.ndjson records.

Execution contract:

1. Order follows manifest sequence: AC-01, AC-02, AC-03, PC-01, LIQ-01, ENTCONN-01, RR-01, XSW-01, AUDCONF-01, CACHE-01.
2. Global throttle 5 rps shared across all modules. A single requests.Session wrapper enforces pacing; no module implements its own timing.
3. Each execution record contains: Class ID, timestamp UTC, request digest (no secrets), response status, latency ms, outcome enum (accepted, rejected, inconclusive), evidence bundle path under findings/, raw request/response pair preserved for replay.
4. An outcome counts accepted only when the mutated variant succeeds where the untampered baseline also succeeded, and a deliberately invalid negative control failed. Any probe missing its negative control records inconclusive by default. This guardrail exists because an endpoint accepting everything produces false positives otherwise.
5. Every mutation tested against sandbox tenant only. Nothing touches out-of-scope hosts; the scope gate data blocks any request whose destination host fails the wildcard match.
6. Zero destructive actions in v1. Read-only enumeration plus crafted authentication replays only. Preview-send email paths use benign marker strings carrying no payloads aimed at files or templates until a human approves deeper testing.
7. Timeouts default 15 seconds with two retries maximum, exponential backoff between them, honoring the patience the program RoE expects.

### Stage 4. Triage

Purpose: convert accepted probe outcomes into structured findings while filtering duplicates against public disclosure history.

Inputs: probe_executions.ndjson plus the dup-filter tradecraft sources cited in the catalogue section.

Steps:

1. Promote every accepted outcome into a candidate finding record containing Class ID, evidence bundle path, severity expectation from manifest, and a draft impact statement drawn from the class description text.
2. Dup-check each candidate against HackerOne disclosed corpus queries described earlier (severity_rating, cwe, disclosed_at Lucene filters, oauth oidc auth0 terms). Queries run read-only through API v1 GET api.hackerone.com/v1/hackers/hacktivity documented last revised 2026-09-23.
3. Cross-reference Bugcrowd CrowdStream accept metadata on the engagement page for target names matching our candidate surfaces and priority levels recently seen there.
4. Apply known-issues awareness next. The program page lists 481 historical known issues across 134 distinct problems per huntdeck.io snapshot dated late November 2026; anything resembling a CrowdStream-known target-category pairing gets flagged probable-duplicate and demoted from report-ready status pending manual review.
5. Every surviving finding gets scored confidence high, medium, low derived from: negative-control presence (required for high), reproducibility count three consecutive replays minimum for high, dup-check cleanliness margin fresh-corpus sweep within past seven days for high.
6. Write findings.jsonl records never deleting anything; corrections append superseding records referencing prior record ids preserving full audit trail permanently.

Nothing at this stage claims severity ratings. Severity language stays out of every automated artifact because severity justification belongs to the human writing the final submission, informed by expectations listed but not dictated by manifest fields.

### Stage 5. Report

Purpose: emit draft Bugcrowd submissions ready for George to edit, verify and file.

One markdown draft per findings.jsonl record with confidence high or medium-low-justified-explicitly. Draft filename format {Class-ID}-{short-slug}.md under reports/.

Draft template embedded verbatim inside skill code as constants so future sessions cannot accidentally alter submission wording structure without noticing the diff deliberately:

```
## {Class ID} — {Title}

### Description
{What the endpoint does normally. What our replay changed. What protocol
expectation the behavior violates, citing the authority URLs verbatim.}

### Business Impact
{Plain sentences answering: what does an attacker gain? Which users are affected?
What boundary crossing occurs? No adjectives without concrete backing.}

### Working Proof of Concept
{Numbered reproduction steps using sandbox tenant credentials only.
Exact request/response pair paths referenced from evidence bundles.}

### Discoverability
{How likely another party finds this, judged honestly low/medium/high
with one sentence of reasoning referencing public research activity patterns
cited in the blueprint tradecraft section.}

### Exploitability
{Prerequisites listed plainly. Preconditions met on sandbox tenant stated explicitly.
Anything untested gets named untested here rather than assumed working.}
```

Impact-first writing discipline enforced throughout drafts. The strongest sentence in any report describes what broken boundary allows whom to do what, placed first in Business Impact. Everything else supports that single claim. Triage teams hunt impact statements before checking reproduction steps, so lead with yours.

### Metrics and logging

Every run appends one summary record into state/history/all_runs_summary.jsonl preserving:

- run timestamp, duration total seconds
- counts per Class ID: executed, accepted, inconclusive
- rate-limit near-miss events (any second exceeding 5 requests)
- scope gate warnings emitted
- discovery endpoints captured
- findings promoted by confidence level
- dead authority_url links detected during manifest verification pass

The continuous improvement loop reads all_runs_summary.jsonl first at every new session start. Any Class ID showing zero accepted outcomes across five-plus consecutive runs becomes a review candidate: either improve its probing technique after rechecking its newest citations, or retire it honestly by appending a note to the gaps section of this blueprint. Nothing gets silently deleted.

### False positive guardrails summarized

1. Negative controls mandatory for high-confidence outcomes
2. Three-timestamp replay consistency checks excluding transient cache states
3. Endpoint-pair acceptance confirmation requiring two distinct protected endpoints agreeing
4. Rate limit hard cap shared session-wide, zero exceptions without operator approval recorded
5. Scope gate wildcard matching blocking every non-matching host request pre-flight
6. Dup-check freshness requirement, seven days maximum age sweeping disclosure corpora continuously
7. Severity language absent from automated artifacts, strictly reserved for human-written submissions only

### Success criteria checklist for v1 build completion

A build passes when:

1. programs_tsv adapter loads the real data/programs.tsv Auth0 row with unknown-column tolerance demonstrated live.
2. Scope gate blocks a manage.auth0.com destination attempt and allows a *.cic-bug-bounty.auth0app.com destination attempt, both proven by unit tests exercising those two hostnames.
3. Enumerate populates openid-configuration, jwks, CORS and SAML metadata artifacts, verified manually once against actual bounty sandbox tenant responses.
4. All ten probe modules import cleanly, respect manifest sequence order, and complete a dry-run against the sandbox tenant inside fifteen minutes.
5. Triage produces findings.jsonl records containing required field sets, validated structurally by schema checks written alongside the code and tested together.
6. Report drafts render the correct template headings matching the expected Bugcrowd submission structure word for word, verified side by side against a screenshot stored in build notes.

## Gaps and confidence

Confidence is high throughout Scoping verified. Every program fact carries a primary URL fetched live during this session on 2026-12-02.

Confidence is high for toolkit rows jwt_tool, JWT Editor BApp, SAML Raider BApp and JWT Scanner BApp. Each was verified against a live repository or store page today. Oathtool and pyotp appear only in supporting prose without maintenance-status claims because their status was not verified.

Confidence is medium-high overall for the class catalogue. Every row carries citations fetched today. Strongest rows are AC-01 (five independent sources including one paid disclosed case), PC-01 (four sources including the OAuth Security BCP quote and a public bounty narrative) and XSW-01 (four sources spanning three years with twin December 2025 publications plus the PortSwigger research naming Void Canonicalization publicly). Weakest rows are AUDCONF-01 (strong institutional source, no concrete paid instance linked yet) and CACHE-01 (two strong vendor advisories, no third-party disclosed writeup found yet). Both stay probe-worthy but expectations stay calibrated modestly until a public successful claim surfaces somewhere supporting stronger confirmation later.

Classes deliberately excluded pending better citations, parked here so nobody mistakes their absence for skepticism: state-parameter login-CSRF end-to-end disclosed examples beyond the vendor documentation note already referenced, refresh-token rotation gap findings beyond vendor advisories cited, MFA/TOTP bypass classes specific to Guardian integrations, FGA API-specific attack classes beyond scope-surface presence inference noted earlier, anything involving password reset flows, account linking edge cases or invitation flows. All plausible territory. None met the citation bar today. New research rounds start here whenever session time returns to this blueprint.

UNVERIFIED items collected for your insider answer George, ranked fastest-answer-first: (1) does your data/programs.tsv Auth0 row match what bugcrowd.com/engagements/auth0-okta shows when you check tomorrow morning, especially regarding sandbox tenant credentials availability via the Bugcrowd Ninja credentials announcement dated 2024-11-18 seen on tracker snapshots; (2) whether program policy permits testing your own separate demo tenant alongside the sandbox tenant provided findings reproduce identically there before submission; (3) whether yuzu answers clarifying scope questions posted through CrowdStream comments, something observed active recently elsewhere on other engagements.

End of blueprint. Created 2026-12-02 by ops-research agent o2 during run 2026-12-02-cyber-agent-arsenal. Every time-sensitive claim carries its verification date inline, and whatever remains uncertain lives honestly inside Gaps above.
