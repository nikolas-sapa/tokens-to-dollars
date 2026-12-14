#!/usr/bin/env python3
"""Query ProjectDiscovery awesome-search-queries exports without network access."""

import argparse
import json
import sys
from pathlib import Path


def load_entries(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit("error: cannot load queries JSON: %s" % exc)
    if not isinstance(data, list):
        raise SystemExit("error: expected top-level JSON list")
    return [x for x in data if isinstance(x, dict) and isinstance(x.get("name"), str)]


def flatten(entries, platform=None, product=None, vendor=None, entry_type=None, match=None):
    out = []
    product_l = product.lower() if product else None
    vendor_l = vendor.lower() if vendor else None
    type_l = entry_type.lower() if entry_type else None
    platform_l = platform.lower() if platform else None
    match_l = match.lower() if match else None
    for ent in entries:
        name = ent.get("name") or ""
        ent_vendor = ent.get("vendor") or ""
        ent_type = ent.get("type") or ""
        if product_l and product_l != name.lower():
            continue
        if vendor_l and vendor_l != ent_vendor.lower():
            continue
        if type_l and type_l != ent_type.lower():
            continue
        if match_l and match_l not in " ".join([name, ent_vendor, ent_type, ent.get("category") or ""]).lower():
            continue
        for eng in ent.get("engines") or []:
            if not isinstance(eng, dict):
                continue
            plat = eng.get("platform") or ""
            if platform_l and platform_l != plat.lower():
                continue
            queries = [q for q in (eng.get("queries") or []) if isinstance(q, str)]
            if queries:
                out.append({
                    "name": name,
                    "vendor": ent_vendor or None,
                    "type": ent_type or None,
                    "category": ent.get("category"),
                    "platform": plat,
                    "queries": queries,
                })
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--queries", required=True, help="path to QUERIES.json")
    ap.add_argument("--product", help="exact product name, case-insensitive")
    ap.add_argument("--vendor", help="exact vendor name, case-insensitive")
    ap.add_argument("--type", help="exact type, e.g. product/vendor/honeypot")
    ap.add_argument("--platform", help="engine name, e.g. shodan/censys/fofa/hunterhow")
    ap.add_argument("--match", help="case-insensitive substring over name/vendor/type/category")
    ap.add_argument("--list-types", action="store_true", help="list type counts and exit")
    args = ap.parse_args()

    entries = load_entries(args.queries)
    if args.list_types:
        counts = {}
        for ent in entries:
            key = ent.get("type") or "untyped"
            counts[key] = counts.get(key, 0) + 1
        print(json.dumps({"types": sorted({"type": k, "count": v} for k, v in counts.items())}, indent=2))
        return 0

    rows = flatten(entries, args.platform, args.product, args.vendor, args.type, args.match)
    print(json.dumps({"count": len(rows), "results": rows}, indent=2, ensure_ascii=False))
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
