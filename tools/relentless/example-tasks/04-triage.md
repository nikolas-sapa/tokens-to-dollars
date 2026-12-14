Do a **triage and adversarial-quality pass** on everything currently sitting in `reports/`.

For each report in `reports/*/`:

1. **Dedupe with citations.** Search the project's changelog, the vendor's release notes, public
   advisories (GitHub Security Advisories, NVD, the program's own disclosed-report list, the relevant
   project's issue tracker) for the same or a related fix. Write the verdict and the URLs into the
   report's dedupe line. "Not found" is a valid verdict only after you searched.
2. **Attack your own finding.** Write the strongest rejection a vendor reviewer would send
   ("this is the documented trust model", "requires a compromised server", "by design") and then
   either rebut it with evidence or downgrade the report. A report that cannot survive its own
   rebuttal should be moved to `reports/<program>/rejected/` with a note — that is a win, it saves a
   wasted submission and protects the researcher's reputation.
3. **Evidence completeness.** Every claim needs a file:line or a command+output. If a line number
   drifted, re-derive it against the current HEAD and fix the report. Reports with stale line numbers
   are what get findings rejected.
4. **Scope check.** Confirm the asset is in scope per the manifest, the version is affected, and the
   report says which version. Add "Affected version" if missing.

Finish by rewriting `reports/<program>/README.md` so a human can read the directory in 60 seconds and
know exactly what is ready to send, what needs proof, and what is dead.
