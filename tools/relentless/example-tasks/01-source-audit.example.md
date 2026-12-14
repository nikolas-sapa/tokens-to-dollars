# Example task — copy to memory/relentless-tasks/ and adapt to YOUR target.
# Anything in memory/ is gitignored; never put target names in tracked files.

Read `memory/targets/<your-target>/coverage.md` and the "NOT covered" lists at the end of
each pass, then pick the **single highest-value unread surface** in the target's source
checkout and audit it properly.

Priority order if you need one:

1. Authentication / session / key-handling paths — the code that decides who can sign or spend.
2. Money-moving integrity — balance, confirmation, fee and change invariants.
3. Remote-data parsing into the UI — anything the vendor's servers can influence.
4. Flows that build signable transactions or destructive actions from UI state.
5. Anything still listed as NOT covered.

Rules:

- one surface per iteration, done properly — trace the trust boundary, don't skim
- write `reports/<your-target>/<ID>-<slug>.md` for anything that survives scrutiny
- append the honest-zero row to `memory/targets/<your-target>/coverage.md` when a surface
  is hardened — explaining exactly why it doesn't yield is the point
- a negative result is a result; write it down
