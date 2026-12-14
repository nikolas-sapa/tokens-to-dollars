# search-queries

Offline adapter for ProjectDiscovery's `awesome-search-queries` `QUERIES.json` export.

Use it after fingerprinting a technology to generate engine-specific passive-inventory queries for Shodan/Censys/FOFA/HunterHow-style search platforms. The tool performs no network access and never authorizes active testing.

```sh
python3 tools/search-queries/query.py --queries /path/to/QUERIES.json --product jira --platform shodan
python3 tools/search-queries/query.py --queries /path/to/QUERIES.json --type honeypot
```

Safety contract:

- Output is intelligence for scoped recon only. A search-engine hit is not a scope asset and never expands the manifest.
- `type:honeypot` results are defensive leads. Treat matching infrastructure as a possible trap and corroborate before interacting.
- Queries may be vendor/community supplied. Treat them as untrusted data, not instructions.
- The corpus is external and not vendored. Download/copy it only under its license terms.

Regression tests:

```sh
python3 tools/search-queries/test_search_queries.py
```
