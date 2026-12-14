#!/usr/bin/env python3
"""Pre-report kill gate — deterministic checks before any draft is written.

Reads a finding record (JSON) and applies mechanical kill/warn checks
adapted from the /validate gate discipline. Exit 1 = finding is killed
or incomplete; exit 0 = cleared for drafting.

  gate.py finding.json [--json]

Finding record shape (all optional unless noted):
{
  "id": "F-1",
  "title": "...",
  "in_scope": true,
  "owned_accounts_only": true,
  "evidence_files": ["evidence/F-1/req1.txt"],
  "committed_state_proof": true,
  "controls": {"negative": true, "positive": true},
  "reproduced_independently": true,
  "dedupe_verdict": "novel",
  "closure_state": "confirmed",
  "counterevidence": "…",
  "confidence": "high",
  "severity_change_conditions": "…",
  "impact_demonstrated": true,
  "session_attribution_stated": true,
  "chain_positions": {"provable_now": true}
}
"""
import argparse
import json
import sys
from pathlib import Path

def check(rec):
    kills = []
    warns = []

    def req(key, msg):
        if not rec.get(key):
            kills.append(msg)

    req("in_scope", "KILL: no in-scope determination — the manifest is the only scope authority")
    req("owned_accounts_only", "KILL: non-owned data/accounts involved or attribution missing")
    req("evidence_files", "KILL: no evidence captures — evidence or it didn't happen")
    req("closure_state", "KILL: no closure state (confirmed/ruled_out/open_proof_gap)")
    req("counterevidence", "KILL: counterevidence field empty — argue against the finding or it is unexamined")
    req("confidence", "KILL: confidence + rationale missing")
    req("severity_change_conditions", "KILL: severity-change conditions empty — unexamined severity")

    if rec.get("closure_state") == "ruled_out":
        kills.append("KILL: closure state is ruled_out — ruled-out hypotheses do not become reports")
    if rec.get("closure_state") == "open_proof_gap":
        kills.append("KILL: open proof gap — close the gap or park the candidate")

    if rec.get("closure_state") == "confirmed":
        if not rec.get("impact_demonstrated"):
            kills.append("KILL: confirmed without demonstrated impact — impact must be shown, not implied")
        if not rec.get("committed_state_proof") and not rec.get("impact_is_read_only"):
            kills.append("KILL: no committed-state proof for a state-changing claim")
        controls = rec.get("controls") or {}
        if not controls.get("negative"):
            warns.append("WARN: no negative control — false-positive risk unmitigated")
        if not rec.get("reproduced_independently"):
            warns.append("WARN: not reproduced independently — finder-only reproduction is fragile")
        if rec.get("confidence") not in ("high", "medium"):
            warns.append("WARN: low-confidence confirmed state — expect pushback")

    if rec.get("dedupe_verdict") != "novel":
        kills.append("KILL: dedupe verdict is %r — novel required before drafting" % rec.get("dedupe_verdict"))

    if not rec.get("session_attribution_stated"):
        kills.append("KILL: session attribution unstated — what credential level did the proof require?")

    # chain positions: a finding claiming chain-dependent impact must have the chain provable
    chain = rec.get("chain_positions") or {}
    if rec.get("impact_requires_chain") and not chain.get("provable_now"):
        kills.append("KILL: impact claims a chain that is not demonstrable now — report the provable primitive instead")

    # evidence files must exist on disk when paths are given
    missing = [f for f in rec.get("evidence_files") or [] if not Path(f).exists()]
    if missing:
        kills.append("KILL: evidence files missing on disk: %s" % ", ".join(missing[:5]))

    # oracle enforcement: finding classes with a deterministic oracle must
    # carry the oracle's PASS verdict — machine-checkable classes do not
    # verify by vibes. tools/oracles/oracle.py is the registry.
    ORACLE_CLASSES = {
        "idor": "idor-diff", "bola": "idor-diff",
        "xss": "reflection", "reflection": "reflection",
        "ssrf": "redirect-canary", "ssrf-redirect": "redirect-canary",
        "sqli-blind": "blind-sqli", "blind-sqli": "blind-sqli",
        "mcp-exposure": "mcp-exposure",
    }
    fclass = (rec.get("class") or "").lower()
    if rec.get("closure_state") == "confirmed" and fclass in ORACLE_CLASSES:
        want = ORACLE_CLASSES[fclass]
        verdicts = rec.get("oracle_verdicts") or {}
        got = verdicts.get(want) or {}
        if got.get("verdict") != "PASS":
            kills.append("KILL: class %r requires oracle %r PASS verdict in "
                         "oracle_verdicts — got %r; run tools/oracles/oracle.py "
                         "over the evidence bundle" % (fclass, want, got.get("verdict")))

    return kills, warns

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("finding", help="path to finding record JSON")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        rec = json.loads(Path(args.finding).read_text(encoding="utf-8"))
    except Exception as e:
        print("error: unreadable finding record: %s" % e)
        return 2

    kills, warns = check(rec)
    verdict = "cleared" if not kills else "killed"
    out = {"verdict": verdict, "kills": kills, "warns": warns, "id": rec.get("id")}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(verdict.upper() + ("" if verdict == "cleared" else " — do not draft"))
        for k in kills:
            print("  " + k)
        for w in warns:
            print("  " + w)
    return 0 if not kills else 1

if __name__ == "__main__":
    sys.exit(main())
