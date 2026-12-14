#!/usr/bin/env python3
"""pr_body_scan.py — egress-scan a generated PR body before any `gh pr
create` call. This tool never creates or merges a PR; it only emits the
sanitized body and a verdict for the caller."""
import argparse, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "tools" / "content-scan" / "scan.py"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("body_file")
    ap.add_argument("--out")
    args = ap.parse_args()
    text = Path(args.body_file).read_text(encoding="utf-8")
    scan = subprocess.run(["python3", str(SCAN), "--egress"], input=text,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=20)
    try:
        verdict = json.loads(scan.stdout)
    except json.JSONDecodeError:
        print("scanner did not return JSON; failing closed", file=sys.stderr)
        return 2
    san = subprocess.run(["python3", str(SCAN), "--egress", "--sanitize"],
                         input=text, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, timeout=20)
    if san.stdout.startswith("[unsafe:") or verdict.get("verdict") == "hostile":
        print(json.dumps({"passed": False, "scan": verdict}, indent=2))
        return 1
    out = san.stdout
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
    print(json.dumps({"passed": True, "scan": verdict,
                      "body": args.out or "stdout"}, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
