import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import importlib.util
spec = importlib.util.spec_from_file_location("wrap", Path(__file__).with_name("wrap.py"))
wrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrap)

class PacingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.tmp.name, "memory", "targets", "acme"), exist_ok=True)
        self.old_root = wrap.ROOT
        wrap.ROOT = self.tmp.name

    def tearDown(self):
        wrap.ROOT = self.old_root
        self.tmp.cleanup()

    def test_halving_on_trip(self):
        state = {}
        wrap.pacing_update("acme", "httpx", 10, state, tripped=True)
        self.assertEqual(state["httpx"]["rate"], 5)
        wrap.pacing_update("acme", "httpx", 10, state, tripped=True)
        self.assertEqual(state["httpx"]["rate"], 2)
        self.assertEqual(state["httpx"]["trips"], 2)

    def test_additive_recovery_capped(self):
        state = {"httpx": {"rate": 3, "trips": 1, "clean_runs": 0}}
        wrap.pacing_update("acme", "httpx", 10, state, tripped=False)
        self.assertEqual(state["httpx"]["rate"], 4)
        state["httpx"]["rate"] = 10
        wrap.pacing_update("acme", "httpx", 10, state, tripped=False)
        self.assertEqual(state["httpx"]["rate"], 10)

    def test_floor_is_one(self):
        state = {"httpx": {"rate": 1, "trips": 0, "clean_runs": 0}}
        wrap.pacing_update("acme", "httpx", 10, state, tripped=True)
        self.assertEqual(state["httpx"]["rate"], 1)

    def test_effective_rate_clamps(self):
        wrap.pacing_write("acme", {"httpx": {"rate": 2, "trips": 3, "clean_runs": 0}})
        eff, _ = wrap.pacing_effective_rate("acme", "httpx", 10)
        self.assertEqual(eff, 2)
        eff2, _ = wrap.pacing_effective_rate("acme", "httpx", 1)
        self.assertEqual(eff2, 1)

    def test_trip_resets_clean_runs(self):
        state = {"httpx": {"rate": 8, "trips": 0, "clean_runs": 5}}
        wrap.pacing_update("acme", "httpx", 10, state, tripped=True)
        self.assertEqual(state["httpx"]["clean_runs"], 0)
        self.assertEqual(state["httpx"]["rate"], 4)

    def test_ua_injected_only_when_absent(self):
        out = wrap.inject_identity_headers(["httpx"], "httpx", [], "acme")
        self.assertIn("-H", out)
        self.assertTrue(any("User-Agent" in a and "program=acme" in a for a in out))
        out2 = wrap.inject_identity_headers(["httpx"], "httpx", ["-H", "user-agent: mine"], "acme")
        self.assertNotIn("User-Agent", " ".join(out2[1:]))
        out3 = wrap.inject_identity_headers(["subfinder"], "subfinder", [], "acme")
        self.assertEqual(out3, ["subfinder"])

if __name__ == "__main__":
    unittest.main()
