# Sample submit checklist — synthetic demo data, not a real engagement

What `reports/<program>/SUBMIT-CHECKLIST.md` looks like after a few runs
through `skills/reporter`. One line per draft, disposition first — the
human's 30-second read of what to send, what needs work, and what the
pipeline killed on its own:

```
- [ ] F-0002 — ready-for-review — IDOR on /api/orders/{id} — severity high — evidence ok — repro ok — dedupe clean — pending human submit
- [-] F-0004 — needs-evidence — SSRF on /webhooks — missing: committed-state proof (OAST hit captured, no internal read) — returned to verification
- [x] F-0001 — do-not-submit — stored XSS on /profile — reason: duplicate of disclosed h1:1829401, same sink — killed
- [x] F-0003 — do-not-submit — rate-limit bypass on /login — reason: documented trust model, program excludes brute-force-enumeration — killed
```

The point: two of four drafts never wasted a triager's time. A visible
kill is a saved submission — and the payout/spend ledger scores the
whole pipeline honestly either way.
