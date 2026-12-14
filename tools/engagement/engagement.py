#!/usr/bin/env python3
"""Engagement tracker — durable coverage/findings state that survives compaction.

Per-program JSON written atomically on every mutation. `render` produces the
verbatim brief that must be re-injected after any context compaction.

  engagement.py --root memory/targets/acme add --item "GET /api/orders" 
  engagement.py --root memory/targets/acme set --item "GET /api/orders" --status tested --note "no issue"
  engagement.py --root memory/targets/acme finding --id F-1 --title "IDOR on orders"
  engagement.py --root memory/targets/acme render
  engagement.py --root memory/targets/acme gate   # exit 1 if todo/open items remain

Statuses: todo tested gated vuln na open_proof_gap
"""
import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("todo", "tested", "gated", "vuln", "na", "open_proof_gap")

def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def load(path):
    if not path.exists():
        return {"coverage": [], "findings": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        raise SystemExit("error: tracker unreadable — refusing to start empty: %s" % path)

def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def render_brief(data):
    lines = ["# Engagement brief (verbatim — re-inject after compaction)", ""]
    open_items = [c for c in data["coverage"] if c["status"] in ("todo", "open_proof_gap")]
    lines.append("## Coverage (%d items, %d open)" % (len(data["coverage"]), len(open_items)))
    for c in data["coverage"]:
        lines.append("- [%s] %s%s" % (c["status"], c["item"],
                                       (" — " + c["note"]) if c.get("note") else ""))
    if data["findings"]:
        lines.append("")
        lines.append("## Findings")
        for f in data["findings"]:
            lines.append("- %s: %s" % (f["id"], f["title"]))
    if open_items:
        lines.append("")
        lines.append("## STILL TODO (%d)" % len(open_items))
        for c in open_items:
            lines.append("- %s" % c["item"])
    return "\n".join(lines)

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add")
    p.add_argument("--item", required=True)
    p = sub.add_parser("set")
    p.add_argument("--item", required=True)
    p.add_argument("--status", required=True, choices=STATUSES)
    p.add_argument("--note", default="")
    p = sub.add_parser("finding")
    p.add_argument("--id", required=True)
    p.add_argument("--title", required=True)
    sub.add_parser("render")
    sub.add_parser("gate")
    args = ap.parse_args()

    path = Path(args.root) / "engagement.json"
    data = load(path)

    if args.cmd == "add":
        if not any(c["item"] == args.item for c in data["coverage"]):
            data["coverage"].append({"item": args.item, "status": "todo", "note": "", "ts": utcnow()})
        save(path, data)
        print(json.dumps({"status": "added", "item": args.item}))
        return 0
    if args.cmd == "set":
        for c in data["coverage"]:
            if c["item"] == args.item:
                c["status"] = args.status
                c["note"] = args.note
                c["ts"] = utcnow()
                save(path, data)
                print(json.dumps({"status": "updated", "item": args.item}))
                return 0
        print(json.dumps({"error": "item not tracked", "item": args.item}))
        return 1
    if args.cmd == "finding":
        if not any(f["id"] == args.id for f in data["findings"]):
            data["findings"].append({"id": args.id, "title": args.title, "ts": utcnow()})
        save(path, data)
        print(json.dumps({"status": "recorded", "id": args.id}))
        return 0
    if args.cmd == "render":
        print(render_brief(data))
        return 0
    if args.cmd == "gate":
        open_items = [c for c in data["coverage"] if c["status"] in ("todo", "open_proof_gap")]
        print(json.dumps({"open": len(open_items), "items": [c["item"] for c in open_items],
                          "passed": not open_items}))
        return 1 if open_items else 0
    return 2

if __name__ == "__main__":
    sys.exit(main())
