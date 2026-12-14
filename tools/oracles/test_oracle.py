import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("oracle.py")

def run(*args):
    return subprocess.run([sys.executable, str(TOOL), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def write(d, name, text):
    p = Path(d) / name
    p.write_text(text)
    return str(p)

RESP = "HTTP/1.1 %s\r\nContent-Type: %s\r\n%s\r\n\r\n%s"

def make(status=200, ctype="text/html", headers="", body=""):
    line = "HTTP/1.1 %d %s" % (status, "OK" if status == 200 else "X")
    return line + "\r\nContent-Type: " + ctype + "\r\n" + headers + "\r\n\r\n" + body

class OracleTest(unittest.TestCase):
    def test_reflection_no_reflect(self):
        with tempfile.TemporaryDirectory() as d:
            r = write(d, "r.txt", make(body="<html>nothing</html>"))
            p = run("reflection", "--canary", "t2d7x9", "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")

    def test_reflection_script_context_inconclusive(self):
        with tempfile.TemporaryDirectory() as d:
            r = write(d, "r.txt", make(body="<html><script>var x='t2d7x9';</script></html>"))
            p = run("reflection", "--canary", "t2d7x9", "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "INCONCLUSIVE")

    def test_idor_pass(self):
        with tempfile.TemporaryDirectory() as d:
            c = write(d, "c.txt", make(body='{"order": 100, "owner": "me"}'))
            t = write(d, "t.txt", make(body='{"order": 4271, "owner": "victim"}'))
            p = run("idor-diff", "--control", c, "--test", t, "--object-id", "4271")
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "PASS")

    def test_idor_denied_fails(self):
        with tempfile.TemporaryDirectory() as d:
            c = write(d, "c.txt", make(body='{"order": 100}'))
            t = write(d, "t.txt", make(status=403, body="denied"))
            p = run("idor-diff", "--control", c, "--test", t, "--object-id", "4271")
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")

    def test_idor_server_error_inconclusive(self):
        with tempfile.TemporaryDirectory() as d:
            c = write(d, "c.txt", make(body='{"order": 100}'))
            t = write(d, "t.txt", make(status=500, body="oops"))
            p = run("idor-diff", "--control", c, "--test", t)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "INCONCLUSIVE")

    def test_blind_sqli_status_differential(self):
        with tempfile.TemporaryDirectory() as d:
            tr = write(d, "t.txt", make(body="x" * 500))
            fa = write(d, "f.txt", make(status=404, body="x" * 500))
            ba = write(d, "b.txt", make(body="x" * 500))
            p = run("blind-sqli", "--true", tr, "--false", fa, "--baseline", ba)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "PASS")

    def test_blind_sqli_identical_fails(self):
        with tempfile.TemporaryDirectory() as d:
            body = "same content"
            tr = write(d, "t.txt", make(body=body))
            fa = write(d, "f.txt", make(body=body))
            ba = write(d, "b.txt", make(body=body))
            p = run("blind-sqli", "--true", tr, "--false", fa, "--baseline", ba)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")

    def test_mcp_exposure_tools_list(self):
        with tempfile.TemporaryDirectory() as d:
            body = json.dumps({"jsonrpc": "2.0", "result": {"tools": [{"name": "read_file"}]}})
            r = write(d, "r.txt", make(ctype="application/json", body=body))
            p = run("mcp-exposure", "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "PASS")

    def test_mcp_no_markers_fails(self):
        with tempfile.TemporaryDirectory() as d:
            r = write(d, "r.txt", make(body="<html>normal page</html>"))
            p = run("mcp-exposure", "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")

    def test_redirect_canary_pass(self):
        with tempfile.TemporaryDirectory() as d:
            probe = write(d, "p.txt", make(status=302, headers="Location: https://controlled.example/x\r\nx-t2d-probe: 1", body=""))
            follow = write(d, "f.txt", make(headers="x-t2d-controlled: yes", body="controllo body"))
            p = run("redirect-canary", "--probe", probe, "--follow", follow)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "PASS")

    def test_redirect_no_location_fails(self):
        with tempfile.TemporaryDirectory() as d:
            probe = write(d, "p.txt", make(body="no redirect"))
            follow = write(d, "f.txt", make(body="x"))
            p = run("redirect-canary", "--probe", probe, "--follow", follow)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")


    def test_markup_canary_pass(self):
        with tempfile.TemporaryDirectory() as d:
            canary = "t2d<svg/onload=1>'x"
            r = write(d, "r.txt", make(body="<html>Results for: " + canary + "</html>"))
            p = run("reflection", "--canary", canary, "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "PASS")

    def test_markup_canary_encoded_fails(self):
        with tempfile.TemporaryDirectory() as d:
            canary = "t2d<svg/onload=1>'x"
            escaped = "t2d&lt;svg/onload=1&gt;&#x27;x"
            r = write(d, "r.txt", make(body="<html>Results for: " + escaped + "</html>"))
            p = run("reflection", "--canary", canary, "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")

    def test_markup_canary_page_markup_not_false_survival(self):
        # page-legitimate <script> tags must not count as partial survival
        with tempfile.TemporaryDirectory() as d:
            canary = "t2d<svg/onload=1>'x"
            escaped = "t2d&lt;svg/onload=1&gt;&#x27;x"
            r = write(d, "r.txt", make(body="<html><script>var a=1;</script>Results: " + escaped + "</html>"))
            p = run("reflection", "--canary", canary, "--response", r)
            out = json.loads(p.stdout)
            self.assertEqual(out["verdict"], "FAIL")

if __name__ == "__main__":
    unittest.main()
