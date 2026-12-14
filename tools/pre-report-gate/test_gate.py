import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("gate.py")

def run(finding):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(finding, f)
        path = f.name
    return subprocess.run([sys.executable, str(TOOL), path, "--json"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def good_finding(ev):
    return {
        "id": "F-1", "in_scope": True, "owned_accounts_only": True,
        "evidence_files": [str(ev)], "committed_state_proof": True,
        "controls": {"negative": True}, "reproduced_independently": True,
        "dedupe_verdict": "novel", "closure_state": "confirmed",
        "counterevidence": "could be intended", "confidence": "high",
        "severity_change_conditions": "chain would raise",
        "impact_demonstrated": True, "session_attribution_stated": True,
    }

class GateTest(unittest.TestCase):
    def test_good_finding_clears(self):
        with tempfile.NamedTemporaryFile(delete=False) as ev:
            p = run(good_finding(ev.name))
        out = json.loads(p.stdout)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(out["verdict"], "cleared")

    def test_ruled_out_killed(self):
        with tempfile.NamedTemporaryFile(delete=False) as ev:
            f = good_finding(ev.name); f["closure_state"] = "ruled_out"
            p = run(f)
        self.assertEqual(p.returncode, 1)

    def test_no_counterevidence_killed(self):
        with tempfile.NamedTemporaryFile(delete=False) as ev:
            f = good_finding(ev.name); del f["counterevidence"]
            p = run(f)
        out = json.loads(p.stdout)
        self.assertEqual(p.returncode, 1)
        self.assertTrue(any("counterevidence" in k for k in out["kills"]))

    def test_missing_evidence_file_killed(self):
        f = good_finding("/nonexistent/ev.txt")
        p = run(f)
        self.assertEqual(p.returncode, 1)

    def test_unprovable_chain_killed(self):
        with tempfile.NamedTemporaryFile(delete=False) as ev:
            f = good_finding(ev.name)
            f["impact_requires_chain"] = True
            f["chain_positions"] = {"provable_now": False}
            p = run(f)
        self.assertEqual(p.returncode, 1)


    def test_idor_requires_oracle_pass(self):
        with tempfile.NamedTemporaryFile(delete=False) as ev:
            f = good_finding(ev.name)
            f["class"] = "idor"
            p = run(f)
            out = json.loads(p.stdout)
            self.assertEqual(p.returncode, 1)
            self.assertTrue(any("idor-diff" in k for k in out["kills"]))
            f["oracle_verdicts"] = {"idor-diff": {"verdict": "PASS"}}
            p = run(f)
            self.assertEqual(p.returncode, 0, p.stdout)

    def test_uncovered_class_needs_no_oracle(self):
        with tempfile.NamedTemporaryFile(delete=False) as ev:
            f = good_finding(ev.name)
            f["class"] = "business-logic"
            p = run(f)
            self.assertEqual(p.returncode, 0, p.stdout)

if __name__ == "__main__":
    unittest.main()
