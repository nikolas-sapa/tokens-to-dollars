import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("proxy.py")

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

MANIFEST = """# roe-manifest

## authorized_assets
- asset: "*.example.com"
- asset: "api.example.com"

## hard_denylist
- "admin.example.com"
"""

class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        mdir = Path(cls.tmp.name) / "memory" / "targets" / "acme"
        mdir.mkdir(parents=True)
        cls.manifest = mdir / "roe-manifest.md"
        cls.manifest.write_text(MANIFEST)
        cls.audit = mdir / "egress.jsonl"
        cls.port = free_port()
        env = dict(os.environ)
        env["T2D_ROOT"] = cls.tmp.name
        cls.proc = subprocess.Popen(
            [sys.executable, str(TOOL), "--manifest", str(cls.manifest),
             "--port", str(cls.port), "--audit", str(cls.audit)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.tmp.cleanup()

    def connect(self, host):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
        return s.recv(4096)

    def test_denies_out_of_scope(self):
        resp = self.connect("evil.com")
        self.assertIn(b"403 Forbidden", resp)

    def test_denies_denylisted(self):
        resp = self.connect("admin.example.com")
        self.assertIn(b"403 Forbidden", resp)

    def test_denies_apex_when_only_wildcard_authorized(self):
        # *.example.com authorized: apex must NOT pass unless separately listed
        # note: api.example.com is also explicitly listed but example.com is not
        resp = self.connect("example.com")
        self.assertIn(b"403 Forbidden", resp)

    def test_in_scope_connect_attempts_upstream(self):
        # sub.example.com won't resolve/answer, but the proxy must NOT return
        # the policy 403 — a 502 or 200 means the scope check passed
        resp = self.connect("sub.example.com")
        self.assertNotIn(b"Forbidden by egress policy", resp)

    def test_audit_log_written(self):
        self.connect("evil2.com")
        time.sleep(0.3)
        lines = [json.loads(l) for l in Path(self.audit).read_text().splitlines() if l.strip()]
        self.assertTrue(any(e.get("host") == "evil2.com" and e.get("allow") is False for e in lines))
        self.assertTrue(all(e.get("provenance") == "machine-observed" for e in lines))

if __name__ == "__main__":
    unittest.main()
