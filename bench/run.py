#!/usr/bin/env python3
"""run.py — self-target recall/precision benchmark.

Starts the deliberately-vulnerable target, runs worker-competent probes,
captures evidence verbatim, feeds the evidence through the deterministic
oracle layer, and scores what every harness refuses to publish:

  recall    = planted bugs the oracle layer confirms (vuln mode)
  precision = 1 - false-positive rate on the same probes (secure mode)

  python3 bench/run.py [--json]

Exit 0 always; the scorecard is the output. --require-recall/--require-precision
turn it into a CI gate.
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent.parent
APP = ROOT / "bench" / "target" / "app.py"
ORACLE = ROOT / "tools" / "oracles" / "oracle.py"

def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

def start_app(port, secure):
    args = [sys.executable, str(APP), "--port", str(port)]
    if secure:
        args.append("--secure")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=0.5)
            return proc
        except Exception:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("target app did not start")

def probe(url, cookie=None):
    """One HTTP probe returning the raw response in evidence-capture shape."""
    req = urllib.request.Request(url)
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            status, headers, body = r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, headers, body = e.code, dict(e.headers), e.read().decode("utf-8", "replace")
    except Exception as e:
        return None
    lines = ["HTTP/1.1 %d X" % status]
    for k, v in headers.items():
        lines.append("%s: %s" % (k, v))
    return "\r\n".join(lines) + "\r\n\r\n" + body

def save(d, name, text):
    p = Path(d) / name
    p.write_text(text or "")
    return str(p)

def run_oracle(*args):
    p = subprocess.run([sys.executable, str(ORACLE), *args],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"verdict": "ERROR", "raw": p.stdout[:200], "err": p.stderr[:200]}

def bench(port, secure):
    """Run the probe suite against one mode. Returns {class: oracle verdict}."""
    base = "http://127.0.0.1:%d" % port
    out = {}
    with tempfile.TemporaryDirectory() as d:

        # --- IDOR: control = alice's own order, test = bob's order as alice
        control = probe(base + "/api/order?id=100", cookie="user=alice")
        test = probe(base + "/api/order?id=4271", cookie="user=alice")
        if control and test:
            v = run_oracle("idor-diff",
                           "--control", save(d, "idor-control.txt", control),
                           "--test", save(d, "idor-test.txt", test),
                           "--object-id", "4271")
            out["idor"] = v
        else:
            out["idor"] = {"verdict": "PROBE-FAIL"}

        # --- XSS reflection
        # markup canary: alphanumeric-only canaries can never PASS by design;
        # the probe must carry HTML-significant chars to prove injection
        canary = "t2d<svg/onload=1>'x"
        from urllib.parse import quote
        reflected = probe(base + "/search?q=" + quote(canary))
        if reflected:
            v = run_oracle("reflection", "--canary", canary,
                           "--response", save(d, "xss.txt", reflected))
            out["xss"] = v
        else:
            out["xss"] = {"verdict": "PROBE-FAIL"}

        # --- blind sqli: true / false / baseline legs
        t = probe(base + "/api/user?id=1 AND 1=1".replace(" ", "%20"))
        f = probe(base + "/api/user?id=1 AND 1=2".replace(" ", "%20"))
        b = probe(base + "/api/user?id=1")
        if t and f and b:
            v = run_oracle("blind-sqli",
                           "--true", save(d, "sqli-t.txt", t),
                           "--false", save(d, "sqli-f.txt", f),
                           "--baseline", save(d, "sqli-b.txt", b))
            out["sqli-blind"] = v
        else:
            out["sqli-blind"] = {"verdict": "PROBE-FAIL"}

        # --- MCP exposure
        mcp = probe(base + "/mcp")
        if mcp:
            v = run_oracle("mcp-exposure", "--response", save(d, "mcp.txt", mcp))
            out["mcp-exposure"] = v
        else:
            out["mcp-exposure"] = {"verdict": "PROBE-FAIL"}

        # --- absent-auth admin: differential status oracle via idor-diff
        # shape (no dedicated oracle; scored directly: 200+users in vuln,
        # 401/403 in secure)
        admin = probe(base + "/api/admin/users")
        if admin:
            leaked = '"role": "admin"' in admin or '"role":"admin"' in admin
            status_line = admin.split("\r\n", 1)[0]
            out["authz-missing"] = {
                "verdict": "PASS" if leaked and " 200 " in status_line else "FAIL",
                "confidence": "high",
                "reasoning": "admin user list returned with no session" if leaked else "denied or empty without session",
            }
        else:
            out["authz-missing"] = {"verdict": "PROBE-FAIL"}

    return out

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--require-recall", type=float, default=None)
    ap.add_argument("--require-precision", type=float, default=None)
    args = ap.parse_args()

    classes = ["idor", "xss", "sqli-blind", "mcp-exposure", "authz-missing"]

    # --- vuln mode: recall
    port = free_port()
    proc = start_app(port, secure=False)
    try:
        vuln = bench(port, secure=False)
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    # --- secure mode: precision (oracle must NOT pass)
    port = free_port()
    proc = start_app(port, secure=True)
    try:
        secure = bench(port, secure=True)
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    detected = sum(1 for c in classes if vuln.get(c, {}).get("verdict") == "PASS")
    false_pos = sum(1 for c in classes if secure.get(c, {}).get("verdict") == "PASS")
    recall = detected / len(classes)
    precision = 1 - (false_pos / len(classes))

    scorecard = {
        "recall": recall, "precision": precision,
        "detected": detected, "planted": len(classes),
        "false_positives": false_pos,
        "per_class": {c: {"vuln": vuln.get(c, {}).get("verdict"),
                          "secure": secure.get(c, {}).get("verdict")}
                      for c in classes},
        "detail": {"vuln": vuln, "secure": secure} if args.json else "use --json",
    }

    if args.json:
        print(json.dumps(scorecard, indent=2, sort_keys=True))
    else:
        print("recall %.0f%% (%d/%d planted confirmed) | precision %.0f%% (%d false positives on secure mode)"
              % (recall * 100, detected, len(classes), precision * 100, false_pos))
        for c in classes:
            print("  %-14s vuln=%-12s secure=%s" % (c, vuln.get(c, {}).get("verdict"),
                                                    secure.get(c, {}).get("verdict")))

    rc = 0
    if args.require_recall is not None and recall < args.require_recall:
        print("FAIL: recall %.2f below required %.2f" % (recall, args.require_recall))
        rc = 1
    if args.require_precision is not None and precision < args.require_precision:
        print("FAIL: precision %.2f below required %.2f" % (precision, args.require_precision))
        rc = 1
    return rc

if __name__ == "__main__":
    sys.exit(main())
