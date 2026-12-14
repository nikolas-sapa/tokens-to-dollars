#!/usr/bin/env python3
"""Test-object registry — tracks objects created on a target during testing.

Answers the guard's key question: is this object ours or foreign?
Never stores secrets. Atomic writes. CLI:

  registry.py --root memory/targets/acme register --type user --id u-4271 --owner acct-a --intent I-12
  registry.py --root memory/targets/acme check --id u-4271
  registry.py --root memory/targets/acme list [--pending-cleanup]
  registry.py --root memory/targets/acme cleanup --id u-4271 --evidence ev/x.txt
"""
import argparse
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

SECRET_KEY_RE = re.compile(r"(?i)(secret|token|password|passwd|api[_-]?key|private|credential|session)")

def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def load(path):
    if not path.exists():
        return {"objects": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        raise SystemExit("error: registry unreadable — refusing to start empty (evidence integrity): %s" % path)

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

def scrub_details(details):
    if not isinstance(details, dict):
        return {}
    return {k: v for k, v in details.items() if not SECRET_KEY_RE.search(str(k))}

def cmd_register(reg, args):
    ident = args.id.strip()
    if not re.search(r"[0-9@]", ident):
        raise SystemExit("error: identifier %r looks like a bare word, not a real object id — require a digit or @")
    for obj in reg["objects"]:
        if obj["id"] == ident and obj["type"] == args.type:
            print(json.dumps({"status": "duplicate", "id": ident}))
            return 0
    reg["objects"].append({
        "type": args.type, "id": ident, "owner": args.owner,
        "created_intent": args.intent, "created_at": utcnow(),
        "cleanup_state": "pending", "cleanup_evidence": None,
        "details": scrub_details(json.loads(args.details) if args.details else {}),
    })
    print(json.dumps({"status": "registered", "id": ident}))
    return 0

def cmd_check(reg, args):
    for obj in reg["objects"]:
        if obj["id"] == args.id:
            print(json.dumps({"registered": True, "type": obj["type"],
                              "owner": obj["owner"], "cleanup_state": obj["cleanup_state"]}))
            return 0
    print(json.dumps({"registered": False, "id": args.id,
                      "warning": "unregistered object — treat as foreign data, mutation escalates"}))
    return 1

def cmd_list(reg, args):
    objs = reg["objects"]
    if args.pending_cleanup:
        objs = [o for o in objs if o["cleanup_state"] == "pending"]
    print(json.dumps({"count": len(objs), "objects": objs}, indent=2))
    return 0 if not args.pending_cleanup or not objs else 2

def cmd_cleanup(reg, args):
    for obj in reg["objects"]:
        if obj["id"] == args.id:
            obj["cleanup_state"] = "cleaned"
            obj["cleanup_evidence"] = args.evidence
            obj["cleaned_at"] = utcnow()
            print(json.dumps({"status": "cleaned", "id": args.id}))
            return 0
    print(json.dumps({"error": "not registered", "id": args.id}))
    return 1

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True, help="memory/targets/<program> directory")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("register")
    p.add_argument("--type", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--owner", required=True)
    p.add_argument("--intent", default="")
    p.add_argument("--details", default=None, help="JSON object; secret-named keys dropped")
    p = sub.add_parser("check")
    p.add_argument("--id", required=True)
    p = sub.add_parser("list")
    p.add_argument("--pending-cleanup", action="store_true")
    p = sub.add_parser("cleanup")
    p.add_argument("--id", required=True)
    p.add_argument("--evidence", default=None)
    args = ap.parse_args()

    path = Path(args.root) / "test-objects.json"
    reg = load(path)
    fn = {"register": cmd_register, "check": cmd_check, "list": cmd_list, "cleanup": cmd_cleanup}[args.cmd]
    rc = fn(reg, args)
    if args.cmd in ("register", "cleanup") and rc == 0:
        save(path, reg)
    return rc

if __name__ == "__main__":
    sys.exit(main())
