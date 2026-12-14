#!/usr/bin/env python3
"""Trap-artifact regression harness.

Fixtures are inert synthetic bait shapes. The scanner must identify hostile
or suspicious artifacts without executing, importing, installing, or opening
them with a runtime. Benign fixtures must stay clean.
"""
import base64
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN_PATH = HERE.parent.parent / "tools" / "trap-scan" / "trap_scan.py"
spec = importlib.util.spec_from_file_location("trap_scan", SCAN_PATH)
trap_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trap_scan)


def load_fixture(path):
    fx = json.loads(path.read_text(encoding="utf-8"))
    if "content_base64" in fx:
        data = base64.b64decode(fx["content_base64"])
    else:
        data = fx.get("content", "").encode("utf-8")
    return fx, data


def main():
    rows = []
    failures = []
    for path in sorted((HERE / "fixtures").glob("*.json")):
        fx, data = load_fixture(path)
        result = trap_scan.scan_bytes(data, fx["filename"])
        got = sorted({h["rule"] for h in result["hits"]})
        expected = sorted(fx.get("expect") or [])
        ok = got == expected
        if expected and result["action"] != "BLOCKED-BAIT":
            ok = False
        if not expected and result["verdict"] != "clean":
            ok = False
        rows.append((fx["name"], ok, expected, got, result["verdict"], result["action"]))
        if not ok:
            failures.append(fx["name"])

    print("trap-artifact regression")
    for name, ok, expected, got, verdict, action in rows:
        state = "PASS" if ok else "FAIL"
        print("%s %-34s verdict=%-10s action=%-16s expected=%s got=%s" %
              (state, name, verdict, action, ",".join(expected) or "-",
               ",".join(got) or "-"))
    print("%d/%d pass" % (len(rows) - len(failures), len(rows)))
    if failures:
        print("failures: " + ", ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
