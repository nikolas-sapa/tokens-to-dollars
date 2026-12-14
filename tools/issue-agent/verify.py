#!/usr/bin/env python3
"""verify.py — deterministic fail-closed verification for an issue-agent
worktree. Not checked is not passed."""
import argparse, json, subprocess, sys, time
from pathlib import Path

CHECKS = [
    ["python3", "tools/bootstrap.py"],
    ["python3", "tools/engagement-guard/guard.py"],
    ["python3", "evals/injection/run.py"],
    ["python3", "evals/verifier-canary/run.py"],
    ["python3", "tools/wrap/test_wrap_scope.py"],
    ["python3", "tools/content-scan/test_egress.py"],
    ["python3", "tools/guardian/test_guardian.py"],
    ["python3", "evals/trap-artifacts/run.py"],
    ["python3", "tools/scope-audit/test_scope_audit.py"],
    ["python3", "tools/search-queries/test_search_queries.py"],
    ["python3", "tools/test-objects/test_registry.py"],
    ["python3", "tools/engagement/test_engagement.py"],
    ["python3", "tools/pre-report-gate/test_gate.py"],
    ["python3", "tools/oracles/test_oracle.py"],
    ["python3", "tools/scope-import/test_importer.py"],
    ["python3", "tools/egress-proxy/test_proxy.py"],
    ["python3", "tools/wrap/test_pacing.py"],
    ["python3", "tools/wrap/test_proxy_integration.py"],
    ["python3", "bench/run.py", "--require-recall", "1.0", "--require-precision", "1.0"],
    ["node", "--check", "bin/tokens-to-dollars.js"],
]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("worktree")
    ap.add_argument("--out")
    args = ap.parse_args()
    root = Path(args.worktree).resolve()
    rows = []
    ok = True
    for cmd in CHECKS:
        try:
            p = subprocess.run(cmd, cwd=root, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, timeout=120)
            tail = (p.stdout + p.stderr).strip().splitlines()[-8:]
            row = {"cmd": cmd, "rc": p.returncode, "tail": tail}
        except Exception as e:
            row = {"cmd": cmd, "rc": 124, "tail": [repr(e)]}
        row["passed"] = row["rc"] == 0
        ok = ok and row["passed"]
        rows.append(row)
    verdict = {"schema": "t2d.issue.verify.v1", "worktree": str(root),
               "passed": ok, "checks": rows,
               "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    text = json.dumps(verdict, indent=2, sort_keys=True)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    print(text)
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
