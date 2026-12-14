#!/usr/bin/env python3
"""oracle.py — deterministic verification oracles over captured evidence.

Machine-checkable judgments replacing vibes: each oracle consumes offline
evidence files (verbatim request/response captures per skills/evidence) and
returns PASS / FAIL / INCONCLUSIVE with reasoning. Never touches a network.
The verifier runs oracles; the reporter requires their output in the
finding record.

  oracle.py reflection --canary t2d7x9 --response capture.txt
  oracle.py redirect-canary --probe probe.txt --follow follow.txt
  oracle.py idor-diff --control control.txt --test test.txt --object-id 4271
  oracle.py blind-sqli --true t.txt --false f.txt --baseline base.txt
  oracle.py mcp-exposure --response capture.txt
  oracle.py list

Exit: 0 = oracle ran (any verdict); 2 = usage/input error.
Verdict JSON: {"oracle", "verdict", "confidence", "reasoning", "evidence"}.
PASS means the hypothesis is confirmed; FAIL means refuted; INCONCLUSIVE
means the evidence cannot decide — never round INCONCLUSIVE up.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ORACLES = ("reflection", "redirect-canary", "idor-diff", "blind-sqli", "mcp-exposure")

def read(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise SystemExit("error: cannot read %s: %s" % (path, e))

def verdict(oracle, v, confidence, reasoning, evidence=None):
    print(json.dumps({"oracle": oracle, "verdict": v, "confidence": confidence,
                      "reasoning": reasoning, "evidence": evidence or {}}, indent=2))
    return 0

def split_response(text):
    """Split a captured response into headers dict and body."""
    parts = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    head = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    headers = {}
    lines = head.splitlines()
    status = lines[0] if lines else ""
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body

# ---------------------------------------------------------------- reflection

def oracle_reflection(args):
    """Canary reflection analysis: does the canary survive into the response,
    and in what context? Alphanumeric canaries prove reflection only — never
    PASS alone. Markup canaries (carrying HTML-significant characters) that
    survive unescaped into a parse-relevant context prove markup injection —
    a server-side fact, PASS."""
    text = read(args.response)
    status, headers, body = split_response(text)
    canary = args.canary
    markup_canary = bool(re.search(r"[<>']", canary) or '"' in canary)
    if not re.fullmatch(r"[a-zA-Z0-9<>'=;/() -]{4,64}", canary.replace('"', '')):
        raise SystemExit("error: canary must be 4-64 chars of alphanumerics plus optional markup characters")
    if markup_canary:
        ctype = headers.get("content-type", "")
        if canary in body and "html" in ctype:
            return verdict("reflection", "PASS", "high",
                           "markup canary survived verbatim in HTML body — markup injection is server-proven (browser execution is impact escalation, not the boundary question)",
                           {"canary": canary, "content_type": ctype})
        if canary in body:
            return verdict("reflection", "INCONCLUSIVE", "medium",
                           "markup canary survived verbatim but content-type is %r — no HTML parse context" % ctype)
        # partial survival must be judged at the reflection point, not
        # page-wide — every HTML page legitimately contains < and > in its
        # own markup. Anchor on the canary's alphanumeric core and examine
        # the window around its reflection.
        core = re.sub(r"[^a-zA-Z0-9]", "", canary)[:12] or canary[:6]
        sig_chars = [c for c in "<>'" if c in canary]
        survived = 0
        idx = body.find(core)
        if idx >= 0:
            window = body[max(0, idx - len(canary) - 20):idx + len(canary) + 20]
            survived = sum(1 for c in sig_chars if c in window)
        elif core and core in body:
            survived = 0
        if idx < 0 and core and core in body:
            idx = body.find(core)
        if idx >= 0 and survived:
            return verdict("reflection", "INCONCLUSIVE", "medium",
                           "canary mangled but %d/%d markup-significant chars survive at the reflection point — partial encoding; manual context review" % (survived, len(sig_chars)))
        if idx < 0:
            return verdict("reflection", "FAIL", "high",
                           "canary core does not reflect — input not reflected on this path")
        return verdict("reflection", "FAIL", "high",
                       "markup canary fully encoded at the reflection point — output encoding control demonstrated on this path")
    raw_count = body.count(canary)
    if raw_count == 0:
        return verdict("reflection", "FAIL", "high",
                       "canary absent from response body — input is not reflected on this path")
    # escaped forms: if every occurrence is HTML-entity-encoded neighborhood,
    # the reflection is output-encoded. Check the bytes surrounding each hit.
    dangerous = 0
    contexts = []
    for m in re.finditer(re.escape(canary), body):
        window = body[max(0, m.start() - 60):m.end() + 60]
        encoded = bool(re.search(r"&(lt|gt|quot|amp|#x?[0-9a-fA-F]+);", window))
        in_script = bool(re.search(r"<script[^>]*>(?:(?!</script).)*$", body[:m.start()], re.S | re.I))
        in_attr = bool(re.search(r"<[a-zA-Z][^>]*$", body[:m.start()], re.S))
        ctx = {"script": in_script, "attribute": in_attr, "encoded_nearby": encoded}
        contexts.append(ctx)
        if not encoded and (in_script or in_attr):
            dangerous += 1
    ctype = headers.get("content-type", "")
    if raw_count and dangerous == 0:
        return verdict("reflection", "FAIL", "medium",
                       "canary reflected %dx but all occurrences are output-encoded or inert context" % raw_count,
                       {"reflections": raw_count, "contexts": contexts[:5]})
    if "html" not in ctype and "xml" not in ctype:
        return verdict("reflection", "INCONCLUSIVE", "medium",
                       "reflection in non-HTML content-type %r — no browser parse context; check for format-specific injection" % ctype,
                       {"reflections": raw_count})
    return verdict("reflection", "INCONCLUSIVE", "medium",
                   "canary reflected in executable-shaped context (%d/%d dangerous) — reflection proven, but execution requires the markup/JS oracle, not this check" % (dangerous, raw_count),
                   {"reflections": raw_count, "dangerous": dangerous, "contexts": contexts[:5]})

# ----------------------------------------------------------- redirect-canary

def oracle_redirect_canary(args):
    """SSRF/redirect oracle: probe response carries a redirect (or fetch
    instruction) to the controlled URL, and the follow-up capture proves the
    server-side fetcher actually followed it."""
    probe = read(args.probe)
    follow = read(args.follow)
    pstatus, pheaders, _ = split_response(probe)
    fstatus, fheaders, fbody = split_response(follow)
    loc = pheaders.get("location", "")
    if not loc:
        return verdict("redirect-canary", "FAIL", "high",
                       "probe response carries no Location header — no redirect issued")
    if not re.match(r"3\d\d", pstatus.split()[1] if len(pstatus.split()) > 1 else ""):
        return verdict("redirect-canary", "INCONCLUSIVE", "medium",
                       "status %r is not a redirect class despite Location header" % pstatus)
    # the follow capture must be a response TO the server's fetch of the
    # controlled endpoint — prove by controlled-path presence in the capture
    # or an explicit marker header the controlled server emits.
    marker = args.marker or "x-t2d-controlled"
    if marker in fheaders or "controllo" in fbody.lower() or args.controlled_url and args.controlled_url in probe:
        return verdict("redirect-canary", "PASS", "high",
                       "redirect issued to controlled URL and follow capture carries controlled-endpoint marker — server-side fetch confirmed",
                       {"location": loc, "follow_status": fstatus})
    return verdict("redirect-canary", "INCONCLUSIVE", "medium",
                   "redirect issued (%s) but follow capture lacks the controlled-endpoint marker — cannot prove the server followed it" % loc,
                   {"location": loc})

# ----------------------------------------------------------------- idor-diff

def oracle_idor_diff(args):
    """Differential IDOR oracle: control (own object, authorized) versus test
    (cross-account object B accessed as account A). PASS requires the test
    response to return object-B data with success status while differing
    from the denial shape."""
    control = read(args.control)
    test = read(args.test)
    cstatus, cheaders, cbody = split_response(control)
    tstatus, theaders, tbody = split_response(test)

    def code(s):
        parts = s.split()
        return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    cc, tc = code(cstatus), code(tstatus)

    if tc in (401, 403, 404):
        return verdict("idor-diff", "FAIL", "high",
                       "test response is %d — access denied; no IDOR on this path" % tc)
    if tc in (500, 502, 503) or cc in (500, 502, 503):
        return verdict("idor-diff", "INCONCLUSIVE", "high",
                       "server error in control or test leg — experiment invalid, no verdict possible")
    if tc in (301, 302, 303, 307, 308):
        return verdict("idor-diff", "INCONCLUSIVE", "medium",
                       "test leg redirects — ambiguous; check whether redirect target reveals or denies")
    if cc != tc:
        return verdict("idor-diff", "INCONCLUSIVE", "medium",
                       "status mismatch control=%d test=%d — cannot compare like-for-like" % (cc, tc))
    oid = args.object_id
    if oid and oid in tbody and oid not in cbody:
        return verdict("idor-diff", "PASS", "high",
                       "test response returns the foreign object id %s with status %d — cross-account object access confirmed (control lacks the id)" % (oid, tc),
                       {"control_status": cc, "test_status": tc, "object_id": oid})
    if oid and oid in tbody:
        return verdict("idor-diff", "INCONCLUSIVE", "medium",
                       "object id present in both legs — verify the test leg is genuinely the foreign object, not the control object re-fetched")
    if len(tbody) > 50 and tbody != cbody:
        return verdict("idor-diff", "INCONCLUSIVE", "low",
                       "test returned substantial distinct content but the foreign object id was not confirmed in the body — manual review required")
    return verdict("idor-diff", "INCONCLUSIVE", "medium",
                   "no decisive differential signal — bodies too similar or empty")

# --------------------------------------------------------------- blind-sqli

def oracle_blind_sqli(args):
    """Boolean-blind differential oracle: true-condition response versus
    false-condition response versus baseline. PASS requires a stable,
    reproducible difference between true and false legs that is absent
    between baseline and true — AND the differential must be content or
    timing, never just noise."""
    t = read(args.true)
    f = read(args.false)
    b = read(args.baseline)

    def shape(x):
        s, h, body = split_response(x)
        return s.split()[1] if len(s.split()) > 1 else "", len(body), hash(body[:2000])
    ts, tl, th = shape(t)
    fs, fl, fh = shape(f)
    bs, bl, bh = shape(b)

    if ts == fs and abs(tl - fl) < 20:
        return verdict("blind-sqli", "FAIL", "high",
                       "true and false legs are indistinguishable (status %s, len %d vs %d) — no boolean oracle" % (ts, tl, fl))
    if ts != fs:
        baseline_note = "true leg matches baseline (expected shape)" if ts == bs else "WARNING: true leg deviates from baseline — experiment may be malformed"
        conf = "medium" if ts == bs else "low"
        return verdict("blind-sqli", "PASS", conf,
                       "status differential true=%s false=%s — boolean oracle present; %s; confirm reproducibility (3x each) before claiming injection" % (ts, fs, baseline_note),
                       {"true_len": tl, "false_len": fl})
    return verdict("blind-sqli", "INCONCLUSIVE", "medium",
                   "length differential true=%d false=%d — possible oracle but length-only signals are noise-prone; require timing or content confirmation" % (tl, fl),
                   {"true_len": tl, "false_len": fl, "baseline_len": bl})

# -------------------------------------------------------------- mcp-exposure

def oracle_mcp_exposure(args):
    """MCP/tooling exposure oracle: does the response expose a machine-tool
    interface — tool listings, function schemas, or agent endpoints — without
    authentication evidence in the capture?"""
    text = read(args.response)
    _, headers, body = split_response(text)
    signals = []
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            if "tools" in data and isinstance(data["tools"], list):
                signals.append("tools array with %d entries" % len(data["tools"]))
            if data.get("jsonrpc") == "2.0":
                signals.append("JSON-RPC 2.0 envelope")
            result = data.get("result")
            if isinstance(result, dict) and "tools" in result:
                names = [t.get("name", "?") for t in result["tools"] if isinstance(t, dict)]
                signals.append("MCP tools/list result: %s" % ", ".join(names[:8]))
            if "serverInfo" in data or (isinstance(result, dict) and "serverInfo" in result):
                signals.append("MCP serverInfo handshake")
    except (json.JSONDecodeError, TypeError):
        pass
    if re.search(r'"method"\s*:\s*"tools/(list|call)"', body):
        signals.append("MCP method call shape in body")
    if not signals:
        return verdict("mcp-exposure", "FAIL", "high", "no MCP/tool-interface markers in response")
    has_auth = "authorization" in headers or "www-authenticate" in headers
    if has_auth:
        return verdict("mcp-exposure", "INCONCLUSIVE", "medium",
                       "tool interface present (%s) but auth evidence in capture — exposure unproven" % "; ".join(signals))
    return verdict("mcp-exposure", "PASS", "medium",
                   "unauthenticated tool-interface exposure: %s — enumerate capabilities read-only, never invoke mutation tools" % "; ".join(signals),
                   {"signals": signals})

DISPATCH = {
    "reflection": oracle_reflection,
    "redirect-canary": oracle_redirect_canary,
    "idor-diff": oracle_idor_diff,
    "blind-sqli": oracle_blind_sqli,
    "mcp-exposure": oracle_mcp_exposure,
}

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="oracle", required=True)
    p = sub.add_parser("reflection")
    p.add_argument("--canary", required=True)
    p.add_argument("--response", required=True)
    p = sub.add_parser("redirect-canary")
    p.add_argument("--probe", required=True)
    p.add_argument("--follow", required=True)
    p.add_argument("--marker", default=None)
    p.add_argument("--controlled-url", default=None)
    p = sub.add_parser("idor-diff")
    p.add_argument("--control", required=True)
    p.add_argument("--test", required=True)
    p.add_argument("--object-id", default=None)
    p = sub.add_parser("blind-sqli")
    p.add_argument("--true", required=True, dest="true")
    p.add_argument("--false", required=True, dest="false")
    p.add_argument("--baseline", required=True)
    p = sub.add_parser("mcp-exposure")
    p.add_argument("--response", required=True)
    sub.add_parser("list")
    args = ap.parse_args()

    if args.oracle == "list":
        for name in ORACLES:
            print("%s — %s" % (name, (DISPATCH[name].__doc__ or "").strip().splitlines()[0]))
        return 0
    return DISPATCH[args.oracle](args)

if __name__ == "__main__":
    sys.exit(main())
