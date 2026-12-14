#!/usr/bin/env python3
"""scope_audit.py — deterministic host audit for evidence/PoC captures.

Scans request/response captures and extracts hostnames/IPs, then compares
them with the engagement roe-manifest. Use it on evidence capture files, not
freeform notes: any out-of-scope target-like host in a PoC is a review stop.

Usage:
  python3 tools/scope-audit/audit.py --manifest memory/targets/<program>/roe-manifest.md evidence/<finding-id>/

Output is JSON. Exit 0 when every extracted host is authorized; 3 when any
host is denied/outside or input cannot be verified; 2 for usage/read errors.
Python 3.9+, stdlib only.
"""
import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WRAP_PATH = ROOT / "tools" / "wrap" / "wrap.py"
spec = importlib.util.spec_from_file_location("t2d_wrap", WRAP_PATH)
wrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrap)

MAX_BYTES = 1024 * 1024
TEXT_SUFFIXES = {"", ".txt", ".md", ".json", ".http", ".har", ".log",
                 ".html", ".xml", ".js", ".txt2"}


def host_scope(host, manifest):
    for pat in manifest.get("denied") or []:
        if wrap.match(pat, host, subs=True):
            return "denied"
    if any(wrap.match(p, host, subs=False)
           for p in manifest.get("authorized") or []):
        return "authorized"
    return "outside"


def extract_hosts(text):
    out = []
    for line in text.splitlines():
        out.extend(wrap.line_hosts(line))
    return sorted(set(out))


def iter_files(paths):
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            yield path
        elif path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs.sort()
                for name in sorted(files):
                    yield Path(root) / name
        else:
            raise OSError("input path not found: %s" % raw)


def scan_file(path):
    if path.suffix.lower() not in TEXT_SUFFIXES and path.stat().st_size > MAX_BYTES:
        return [], ["skipped non-text oversized file %s" % path]
    try:
        data = path.read_bytes()[:MAX_BYTES]
    except OSError as e:
        raise OSError("cannot read %s: %s" % (path, e))
    text = data.decode("utf-8", "replace")
    warnings = []
    if path.stat().st_size > MAX_BYTES:
        warnings.append("truncated oversized file %s" % path)
    return extract_hosts(text), warnings


def audit(paths, manifest):
    hosts = {}
    warnings = []
    for path in iter_files(paths):
        file_hosts, file_warnings = scan_file(path)
        warnings += file_warnings
        for host in file_hosts:
            hosts.setdefault(host, set()).add(str(path))
    rows = []
    bad = False
    for host in sorted(hosts):
        scope = host_scope(host, manifest)
        rows.append({"host": host, "scope": scope,
                     "files": sorted(hosts[host])})
        bad = bad or scope in ("denied", "outside")
    return {"passed": not bad and not warnings,
            "hosts": rows, "warnings": warnings,
            "worst": "fail" if bad else "pass"}


def load_manifest(path):
    mp, program = wrap.manifest_path(path)
    if mp is None:
        raise ValueError("manifest must live at memory/targets/<program>/roe-manifest.*")
    manifest = wrap.parse_manifest(mp)
    manifest["program"] = program
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("paths", nargs="+", help="evidence files or directories")
    args = ap.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        result = audit(args.paths, manifest)
    except (OSError, ValueError) as e:
        print(json.dumps({"passed": False, "error": str(e)}, indent=2))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 3 if not result["passed"] else 0


if __name__ == "__main__":
    sys.exit(main())
