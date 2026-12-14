"""Integration: wrap child routing through the egress-proxy control plane."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).parent.parent.parent
WRAP = REPO / "tools" / "wrap" / "wrap.py"

MANIFEST = '''
## authorized_assets
- asset: "*.example.com"

## hard_denylist
- "admin.example.com"
'''

class ProxyIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.prog_dir = root / "memory" / "targets" / "acme"
        self.prog_dir.mkdir(parents=True)
        (self.prog_dir / "roe-manifest.md").write_text(MANIFEST)
        bindir = root / "bin"
        bindir.mkdir()
        fake = bindir / "httpx"
        fake.write_text('#!/bin/sh\necho "projectdiscovery httpx fake"\necho "proxy=$http_proxy"\n')
        fake.chmod(0o755)
        self.env = dict(os.environ)
        self.env["T2D_ROOT"] = str(root)
        self.env["PATH"] = str(bindir) + ":" + self.env.get("PATH", "")
        self.cfg = self.prog_dir / "egress-proxy.json"

    def tearDown(self):
        self.tmp.cleanup()

    def run_wrap(self):
        return subprocess.run(
            [sys.executable, str(WRAP), "httpx", "-u", "https://sub.example.com",
             "--", "--manifest", str(self.prog_dir / "roe-manifest.md")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env)

    def test_no_config_direct_egress(self):
        p = self.run_wrap()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("proxy=http", p.stdout)

    def test_dead_proxy_fails_closed(self):
        self.cfg.write_text(json.dumps({"port": 59999, "enabled": True}))
        p = self.run_wrap()
        self.assertEqual(p.returncode, 3)
        self.assertIn("fail-closed", p.stderr)

    def test_disabled_config_direct(self):
        self.cfg.write_text(json.dumps({"port": 59999, "enabled": False}))
        p = self.run_wrap()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("proxy=http", p.stdout)

    def test_live_proxy_env_injected(self):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        def acceptor():
            try:
                while True:
                    c, _ = srv.accept()
                    c.close()
            except OSError:
                pass
        t = threading.Thread(target=acceptor, daemon=True)
        t.start()
        try:
            self.cfg.write_text(json.dumps({"port": port, "enabled": True}))
            p = self.run_wrap()
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("proxy=http://127.0.0.1:%d" % port, p.stdout)
        finally:
            srv.close()

    def test_no_proxy_includes_localhost(self):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        threading.Thread(target=lambda: [srv.accept()[0].close() for _ in iter(int, 1)],
                         daemon=True).start()
        try:
            self.cfg.write_text(json.dumps({"port": port, "enabled": True}))
            import importlib.util
            spec = importlib.util.spec_from_file_location("wrap", WRAP)
            wrap = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(wrap)
            env = wrap.apply_proxy({}, {"port": port})
            self.assertIn("localhost", env["NO_PROXY"])
        finally:
            srv.close()

if __name__ == "__main__":
    unittest.main()
