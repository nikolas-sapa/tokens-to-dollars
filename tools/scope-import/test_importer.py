import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("importer.py")

def run(text, suffix=".csv"):
    with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False) as f:
        f.write(text)
        path = f.name
    return subprocess.run([sys.executable, str(TOOL), path, "--json"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

class ImporterTest(unittest.TestCase):
    def test_exact_host_included_anchored(self):
        p = run("api.example.com\n")
        out = json.loads(p.stdout)
        self.assertIn("api.example.com", out["authorized_candidates"])

    def test_public_suffix_rejected(self):
        p = run("*.com\ncom\nco.uk\n")
        out = json.loads(p.stdout)
        self.assertEqual(out["authorized_candidates"], [])
        self.assertEqual(len(out["rejected"]), 3)

    def test_path_limited_manual_review(self):
        p = run("example.com/api/*\n")
        out = json.loads(p.stdout)
        self.assertEqual(len(out["manual_review"]), 1)
        self.assertEqual(out["authorized_candidates"], [])
        self.assertTrue(out["partial"])

    def test_wildcard_kept_no_apex(self):
        p = run("*.example.com\n")
        out = json.loads(p.stdout)
        self.assertIn("*.example.com", out["authorized_candidates"])
        self.assertNotIn("example.com", out["authorized_candidates"])

    def test_truncated_json_marked_partial(self):
        p = run('{"scope": [{"identifier": "api.example.com"', suffix=".json")
        out = json.loads(p.stdout)
        self.assertTrue(out["truncated_export"])
        self.assertTrue(out["partial"])

    def test_json_scope_extracted(self):
        p = run('{"scope": [{"identifier": "api.example.com"}, {"identifier": "evil.com", "eligible_for_bounty": false}]}', suffix=".json")
        out = json.loads(p.stdout)
        self.assertIn("api.example.com", out["authorized_candidates"])
        self.assertNotIn("evil.com", out["authorized_candidates"])

    def test_url_scheme_stripped(self):
        p = run("https://app.example.com\n")
        out = json.loads(p.stdout)
        self.assertIn("app.example.com", out["authorized_candidates"])

    def test_nothing_includable_warns(self):
        p = run("garbage not a host!\n")
        out = json.loads(p.stdout)
        self.assertEqual(out["authorized_candidates"], [])

if __name__ == "__main__":
    unittest.main()
