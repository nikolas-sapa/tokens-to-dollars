import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("engagement.py")

def run(root, *args):
    return subprocess.run([sys.executable, str(TOOL), "--root", str(root), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

class EngagementTest(unittest.TestCase):
    def test_add_render_gate_flow(self):
        with tempfile.TemporaryDirectory() as d:
            run(d, "add", "--item", "GET /api/orders")
            p = run(d, "gate")
            self.assertEqual(p.returncode, 1)
            self.assertFalse(json.loads(p.stdout)["passed"])
            run(d, "set", "--item", "GET /api/orders", "--status", "tested", "--note", "no issue")
            p = run(d, "gate")
            self.assertEqual(p.returncode, 0)
            p = run(d, "render")
            self.assertIn("GET /api/orders", p.stdout)
            self.assertIn("verbatim", p.stdout)

    def test_open_proof_gap_blocks_gate(self):
        with tempfile.TemporaryDirectory() as d:
            run(d, "add", "--item", "POST /pay")
            run(d, "set", "--item", "POST /pay", "--status", "open_proof_gap", "--note", "needs sandbox")
            p = run(d, "gate")
            self.assertEqual(p.returncode, 1)
            p = run(d, "render")
            self.assertIn("STILL TODO (1)", p.stdout)

    def test_unreadable_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "engagement.json").write_text("{corrupt")
            p = run(d, "render")
            self.assertNotEqual(p.returncode, 0)

if __name__ == "__main__":
    unittest.main()
