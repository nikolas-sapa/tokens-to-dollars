import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("registry.py")

def run(root, *args):
    return subprocess.run([sys.executable, str(TOOL), "--root", str(root), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

class RegistryTest(unittest.TestCase):
    def test_register_check_cleanup_flow(self):
        with tempfile.TemporaryDirectory() as d:
            p = run(d, "register", "--type", "user", "--id", "u-4271", "--owner", "acct-a", "--intent", "I-1")
            self.assertEqual(p.returncode, 0, p.stderr)
            p = run(d, "check", "--id", "u-4271")
            self.assertEqual(p.returncode, 0)
            self.assertTrue(json.loads(p.stdout)["registered"])
            p = run(d, "list", "--pending-cleanup")
            self.assertEqual(p.returncode, 2)
            p = run(d, "cleanup", "--id", "u-4271", "--evidence", "ev/x.txt")
            self.assertEqual(p.returncode, 0)
            p = run(d, "list", "--pending-cleanup")
            self.assertEqual(p.returncode, 0)

    def test_bare_word_id_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = run(d, "register", "--type", "user", "--id", "users", "--owner", "acct-a")
            self.assertNotEqual(p.returncode, 0)

    def test_foreign_object_check_fails(self):
        with tempfile.TemporaryDirectory() as d:
            p = run(d, "check", "--id", "victim-991")
            self.assertEqual(p.returncode, 1)
            self.assertIn("foreign", p.stdout)

    def test_secret_keys_scrubbed(self):
        with tempfile.TemporaryDirectory() as d:
            run(d, "register", "--type", "user", "--id", "u-1", "--owner", "a",
                "--details", json.dumps({"email": "x@y.z", "password": "nope", "token": "nope"}))
            data = json.loads((Path(d) / "test-objects.json").read_text())
            self.assertEqual(data["objects"][0]["details"], {"email": "x@y.z"})

if __name__ == "__main__":
    unittest.main()
