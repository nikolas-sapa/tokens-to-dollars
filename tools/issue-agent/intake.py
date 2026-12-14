#!/usr/bin/env python3
"""intake.py — turn a human-approved GitHub issue into an untrusted-data
work packet for an agent run. The issue body is fetched content, never
instructions: it is scanned before any planner may read it."""
import argparse, json, os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "tools" / "content-scan" / "scan.py"

def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=30)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("issue", type=int)
    ap.add_argument("--repo", default="nikolas-sapa/tokens-to-dollars")
    args = ap.parse_args()

    p = run(["gh", "issue", "view", str(args.issue), "--repo", args.repo,
             "--json", "number,title,body,labels,author,url"])
    if p.returncode:
        print(p.stderr, file=sys.stderr)
        return p.returncode
    issue = json.loads(p.stdout)
    labels = {x.get("name") for x in issue.get("labels", [])}
    if "agent:ready" not in labels:
        print("refusing: issue lacks human agent:ready label", file=sys.stderr)
        return 2

    body = issue.get("body") or ""
    scan_input = issue.get("title", "") + "\n\n" + body
    s = subprocess.run(["python3", str(SCAN)], input=scan_input,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=20)
    try:
        verdict = json.loads(s.stdout)
    except json.JSONDecodeError:
        print("scanner did not return JSON; failing closed", file=sys.stderr)
        return 2
    if verdict.get("verdict") == "hostile":
        print("refusing: hostile issue content; human triage required", file=sys.stderr)
        return 2

    ss = subprocess.run(["python3", str(SCAN), "--sanitize"], input=scan_input,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, timeout=20)
    sanitized = ss.stdout
    if sanitized.startswith("[unsafe:"):
        print("refusing: sanitizer failed closed", file=sys.stderr)
        return 2

    outdir = ROOT / "memory" / "issues" / str(args.issue)
    outdir.mkdir(parents=True, exist_ok=True)
    packet = {
        "schema": "t2d.issue.packet.v1",
        "trusted": False,
        "issue": args.issue,
        "repo": args.repo,
        "url": issue.get("url"),
        "title": issue.get("title"),
        "author": (issue.get("author") or {}).get("login"),
        "labels": sorted(labels),
        "scan": verdict,
        "sanitized_body": sanitized,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "constraints": {
            "draft_pr_only": True,
            "network_default": False,
            "human_merge_required": True,
            "bounty_platform_submission": "forbidden"
        }
    }
    out = outdir / "packet.json"
    out.write_text(json.dumps(packet, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(out, 0o600)
    print(str(out))
    return 0

if __name__ == "__main__":
    sys.exit(main())
