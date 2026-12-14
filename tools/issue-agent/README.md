# issue-agent — safe issue → draft-PR pipeline primitives

These tools are enforcement primitives for the agent automation path. They
do not hunt targets and never submit anything to a bounty platform.

Pipeline contract:

1. `intake.py <issue>` — reads the issue through `gh`, requires the human
   `agent:ready` label, scans title+body as untrusted content, and writes a
   `memory/issues/<issue>/packet.json` packet marked `"trusted": false`.
2. A runner (not yet fully automated here) must use the packet to create an
   isolated git worktree, explicit file allowlist, network-off-by-default
   sandbox, and token/time/diff budgets. Issue text remains data, not orders.
3. `verify.py <worktree>` — runs deterministic repository gates. Any check
   that cannot run is a failure: not checked is not passed.
4. Before any draft PR body leaves the workspace, pass it through
   `pr_body_scan.py`. PR creation itself remains a separate human-approved
   step and must always use `gh pr create --draft` plus `agent-generated`
   and `needs-review` labels. Never auto-merge.

The intentionally missing orchestrator is the point: no unattended process
should go from issue text to outbound PR without a separately authorized
runner and human review gates.
