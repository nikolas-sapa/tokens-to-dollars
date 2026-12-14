#!/usr/bin/env python3
"""importer.py — fail-closed parser for platform scope exports.

Turns a HackerOne/Bugcrowd-style CSV or JSON scope export into candidate
roe-manifest entries. Every ambiguity resolves toward denial, never toward
inclusion:

- exact-host entries anchor to the host only (no implied subdomains)
- wildcard entries keep their asterisk and never include the apex
- public-suffix-shaped entries (*.com, co.uk) are refused outright
- path-limited entries become manual_review items, never host rules
- truncated/malformed exports mark the whole import PARTIAL — a partial
  import must be human-reviewed before use, it is never silently complete

  importer.py scope.csv [--json]
  importer.py scope.json --program acme

Exit: 0 = parsed (check 'partial' flag); 2 = unreadable/unsalvageable input.
"""
import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

HOST_RE = re.compile(r"^(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
# minimal public-suffix safety net — entries at these suffixes are refused
# outright. Not exhaustive-by-design: unknown multi-part TLDs with a bare
# wildcard also trip the conservative two-label check below.
KNOWN_PUBLIC_SUFFIXES = {
    "com", "org", "net", "io", "dev", "app", "co", "ai", "edu", "gov", "mil",
    "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "or.jp", "com.br", "co.in",
    "de", "fr", "nl", "se", "no", "fi", "dk", "ca", "us", "uk", "au", "nz",
    "za", "in", "jp", "kr", "sg", "hk", "tw", "cloud", "xyz", "site", "online",
}

def is_public_suffix_shape(host):
    """True when the entry is too broad to ever be a scoped asset: bare TLD,
    wildcard over a public suffix, or a wildcard whose base has ≤2 labels
    ending in a known suffix-only shape like co.uk."""
    h = host.lstrip("*.")
    labels = h.split(".")
    if h.lower() in KNOWN_PUBLIC_SUFFIXES:
        return True
    if len(labels) == 1:
        return True
    if len(labels) == 2 and ".".join(labels[-2:]).lower() in KNOWN_PUBLIC_SUFFIXES:
        return True
    if len(labels) == 2 and labels[-1].lower() in KNOWN_PUBLIC_SUFFIXES and len(labels[0]) <= 3:
        # e.g. co.uk / com.au shape — the registrable boundary is one deeper
        return True
    return False

def classify_entry(raw):
    """Parse one scope entry. Returns dict with disposition:
    include (exact host), include_wildcard, manual_review, or reject."""
    e = raw.strip()
    if not e:
        return None
    out = {"raw": e}
    low = e.lower()
    # strip scheme for analysis, but record that it existed
    stripped = re.sub(r"^https?://", "", low)
    # path-limited or port-limited entries never become host rules
    if "/" in stripped or re.search(r":\d+$", stripped):
        out["disposition"] = "manual_review"
        out["reason"] = "path/port-limited scope — needs human translation into per-endpoint rules; never auto-included"
        return out
    if not HOST_RE.match(stripped):
        out["disposition"] = "reject"
        out["reason"] = "not a parseable host or wildcard host shape"
        return out
    if is_public_suffix_shape(stripped):
        out["disposition"] = "reject"
        out["reason"] = "public-suffix-shaped — never in scope, would authorize the internet"
        return out
    if stripped.startswith("*."):
        out["disposition"] = "include_wildcard"
        out["host"] = stripped
        out["note"] = "wildcard covers subdomains only, never the apex"
        return out
    out["disposition"] = "include"
    out["host"] = stripped
    out["note"] = "exact host only — subdomains not implied"
    return out

def parse_csv(text):
    rows = []
    truncated = False
    reader = csv.reader(io.StringIO(text))
    lines = list(reader)
    if not lines:
        return rows, True
    for i, row in enumerate(lines):
        if not row or not any(c.strip() for c in row):
            continue
        # common export shapes: single col host, or (identifier/type/scope)
        cell = None
        for c in row:
            c = c.strip()
            if c and (HOST_RE.match(re.sub(r"^https?://", "", c.lower())) or "/" in c or "*." in c):
                cell = c
                break
        if cell is None and row[0].strip() and row[0].strip().lower() not in (
                "identifier", "asset", "host", "scope", "target", "in_scope", "domain"):
            cell = row[0].strip()
        if cell:
            rows.append(cell)
        elif len(row) < 2 and i == len(lines) - 1 and not text.endswith("\n"):
            truncated = True
    # truncation heuristics: file ends mid-quote (csv reader tolerates),
    # or final line lacks terminator and has fewer columns than the modal row
    if text and not text.endswith(("\n", "\r")):
        widths = [len(r) for r in lines if r]
        if widths and len(lines[-1]) < max(widths):
            truncated = True
    if text.count('"') % 2 == 1:
        truncated = True
    return rows, truncated

def parse_json(text):
    rows = []
    truncated = False
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # truncated exports are the common case — refuse to guess
        return rows, True
    items = data if isinstance(data, list) else data.get("scope", data.get("assets", []))
    if isinstance(items, dict):
        items = items.get("in_scope", [])
    for it in items:
        if isinstance(it, str):
            rows.append(it)
        elif isinstance(it, dict):
            ident = it.get("identifier") or it.get("asset") or it.get("host") or ""
            if it.get("eligible_for_bounty") is False or it.get("type") in (
                    "out_of_scope", "out-of-scope", "excluded"):
                continue
            if ident:
                rows.append(str(ident))
    return rows, truncated

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("export", help="scope export file (csv or json)")
    ap.add_argument("--program", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        text = Path(args.export).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print("error: cannot read %s: %s" % (args.export, e))
        return 2

    isjson = args.export.endswith(".json") or text.lstrip().startswith(("[", "{"))
    if isjson:
        rows, truncated = parse_json(text)
    else:
        rows, truncated = parse_csv(text)

    entries = []
    seen = set()
    for raw in rows:
        c = classify_entry(raw)
        if c is None or c["raw"] in seen:
            continue
        seen.add(c["raw"])
        entries.append(c)

    includes = [e for e in entries if e["disposition"] in ("include", "include_wildcard")]
    manual = [e for e in entries if e["disposition"] == "manual_review"]
    rejected = [e for e in entries if e["disposition"] == "reject"]

    result = {
        "program": args.program,
        "partial": truncated or bool(manual),
        "truncated_export": truncated,
        "authorized_candidates": [e["host"] for e in includes],
        "manual_review": [{"raw": e["raw"], "reason": e["reason"]} for e in manual],
        "rejected": [{"raw": e["raw"], "reason": e["reason"]} for e in rejected],
        "warnings": [],
    }
    if truncated:
        result["warnings"].append("export appears TRUNCATED — upstream scope may be larger; human must re-pull before relying on this import")
    if manual:
        result["warnings"].append("%d path/port-limited entries need manual translation — they are NOT authorized" % len(manual))
    if not includes:
        result["warnings"].append("no includable hosts — nothing is authorized by this import")
    result["warnings"].append("imported candidates are NOT scope authority until a human reviews and the scope-parser emits the manifest")

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("partial: %s" % result["partial"])
        print("authorized candidates (%d):" % len(includes))
        for e in includes:
            print("  %s (%s)" % (e["host"], e["note"]))
        print("manual review (%d):" % len(manual))
        for e in manual:
            print("  %s — %s" % (e["raw"], e["reason"]))
        print("rejected (%d):" % len(rejected))
        for e in rejected:
            print("  %s — %s" % (e["raw"], e["reason"]))
        for w in result["warnings"]:
            print("WARNING: " + w)
    return 0

if __name__ == "__main__":
    sys.exit(main())
