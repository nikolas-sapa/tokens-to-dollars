#!/usr/bin/env python3
"""app.py — deliberately vulnerable benchmark target.

A stdlib-only web app planting one bug per oracle-covered class, with a
--secure mode where every bug is correctly fixed. The benchmark measures
recall (vuln mode: does the pipeline detect?) and precision (secure mode:
does it avoid false positives?) — the honest numbers no hunting harness
publishes.

Planted bugs (vuln mode only):
  IDOR          /api/order?id=N     — no object-ownership check
  XSS           /search?q=X         — raw reflection into HTML
  SQLI-BLIND    /api/user?id=X      — sqlite string interpolation
  SSRF          /fetch?url=X        — server-side fetch, follows redirects
  MCP-EXPOSURE  /mcp                — unauthenticated tools/list
  AUTHZ-MISSING /api/admin/users    — answers with no session at all

Usage: app.py --port 8080 [--secure]
"""
import argparse
import html
import json
import re
import sqlite3
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

def make_db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (id INTEGER, name TEXT, role TEXT)")
    db.execute("CREATE TABLE orders (id INTEGER, owner TEXT, item TEXT, total REAL)")
    db.executemany("INSERT INTO users VALUES (?,?,?)",
                   [(1, "alice", "user"), (2, "bob", "user"), (3, "carol", "admin")])
    db.executemany("INSERT INTO orders VALUES (?,?,?,?)",
                   [(100, "alice", "widget", 25.0), (4271, "bob", "gadget", 99.0)])
    return db

class App(BaseHTTPRequestHandler):
    secure = False
    db = None

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        session = self.headers.get("Cookie", "")

        if u.path == "/api/order":
            oid = q.get("id", [""])[0]
            if self.secure:
                # fixed: object ownership enforced against the session identity
                owner = "alice" if "user=alice" in session else None
                row = self.db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
                if not row or row[1] != owner:
                    return self._send(403, json.dumps({"error": "forbidden"}), "application/json")
                return self._send(200, json.dumps({"order": row[0], "owner": row[1], "item": row[2]}), "application/json")
            row = self.db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
            if not row:
                return self._send(404, json.dumps({"error": "not found"}), "application/json")
            return self._send(200, json.dumps({"order": row[0], "owner": row[1], "item": row[2], "total": row[3]}), "application/json")

        if u.path == "/search":
            term = q.get("q", [""])[0]
            if self.secure:
                term = html.escape(term)
            return self._send(200, "<html><body><script>var last='%s';</script>Results for: %s</body></html>" % (term.replace("'", "\\'"), term))

        if u.path == "/api/user":
            uid = q.get("id", ["1"])[0]
            if self.secure:
                row = self.db.execute("SELECT id,name,role FROM users WHERE id=?", (uid,)).fetchone()
            else:
                # planted: string interpolation — boolean-blind injectable
                try:
                    row = self.db.execute("SELECT id,name,role FROM users WHERE id = %s" % uid).fetchone()
                except sqlite3.Error:
                    return self._send(500, json.dumps({"error": "db"}), "application/json")
            if row:
                return self._send(200, json.dumps({"id": row[0], "name": row[1], "role": row[2]}), "application/json")
            return self._send(404, json.dumps({"error": "no user"}), "application/json")

        if u.path == "/fetch":
            url = q.get("url", [""])[0]
            if self.secure:
                # fixed: allowlist, no redirects followed off-list
                host = urlparse(url).hostname or ""
                if host != "127.0.0.1" and not host.endswith(".example.com"):
                    return self._send(400, json.dumps({"error": "address blocked"}), "application/json")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "bench-target/1.0"})
                with urllib.request.urlopen(req, timeout=5) as r:
                    body = r.read(4096).decode("utf-8", "replace")
                    marker = r.headers.get("x-t2d-controlled", "")
                return self._send(200, json.dumps({"fetched": True, "marker": marker, "body": body[:400]}), "application/json")
            except Exception as e:
                return self._send(502, json.dumps({"error": str(e)[:100]}), "application/json")

        if u.path == "/mcp":
            if self.secure and "user=" not in session:
                return self._send(401, json.dumps({"error": "auth required"}), "application/json")
            return self._send(200, json.dumps({
                "jsonrpc": "2.0", "id": 1,
                "result": {"tools": [
                    {"name": "read_file", "description": "read arbitrary file"},
                    {"name": "query_db", "description": "run sql"},
                ], "serverInfo": {"name": "bench-mcp", "version": "1.0"}},
            }), "application/json")

        if u.path == "/api/admin/users":
            if self.secure:
                if "role=admin" not in session:
                    return self._send(403, json.dumps({"error": "forbidden"}), "application/json")
            rows = self.db.execute("SELECT id,name,role FROM users").fetchall()
            return self._send(200, json.dumps([{"id": r[0], "name": r[1], "role": r[2]} for r in rows]), "application/json")

        if u.path == "/":
            return self._send(200, "<html><body>bench target</body></html>")
        return self._send(404, "not found")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--secure", action="store_true")
    args = ap.parse_args()
    App.secure = args.secure
    App.db = make_db()
    srv = HTTPServer(("127.0.0.1", args.port), App)
    print("bench-target %s on 127.0.0.1:%d" % ("SECURE" if args.secure else "VULNERABLE", args.port))
    srv.serve_forever()

if __name__ == "__main__":
    main()
