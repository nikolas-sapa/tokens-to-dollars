#!/usr/bin/env python3
"""Regression tests for ledger.py — stdlib unittest, no deps.

Locks in: unknown cost is never silently zero, EV is withheld when the
spend denominator is unreliable, malformed-width rows are surfaced,
pending payouts don't count as paid, and latest-status-wins corrections.
Run: python3 tools/ledger/test_ledger.py
"""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ledger", HERE / "ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)

INTENT_HDR = "| date | program | intent-id | worker | model | in-tokens | out-tokens | est-$ | outcome | finding-id |"
PAYOUT_HDR = "| date | program | finding-id | status | amount |"


def write_ledger(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
    f.write(text)
    f.close()
    return Path(f.name)


def run_json(path):
    p = subprocess.run([sys.executable, str(HERE / "ledger.py"),
                        "--ledger", str(path), "--json"],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


class TestUnknownCost(unittest.TestCase):
    def test_valid_rows_sum_normally(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 5.00 | finding | F-1 |",
            "| 2026-01-01 | demo | int-2 | hunt-xss | sonnet | 1000 | 500 | 2.00 | FP | |",
        ]))
        d = run_json(path)
        self.assertEqual(d["spend"]["total_usd"], 7.0)
        self.assertEqual(d["spend"]["unknown_cost_rows"], 0)
        self.assertFalse(d["spend"]["lower_bound"])

    def test_malformed_cost_is_unknown_not_zero(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 5.00 | finding | F-1 |",
            "| 2026-01-01 | demo | int-2 | hunt-xss | sonnet | 1000 | 500 | bad | FP | |",
        ]))
        d = run_json(path)
        self.assertEqual(d["spend"]["total_usd"], 5.0)
        self.assertEqual(d["spend"]["unknown_cost_rows"], 1)
        self.assertTrue(d["spend"]["lower_bound"])
        self.assertFalse(d["ev"]["reliable"])
        # outcome still counts even though cost is unknown
        self.assertEqual(d["yield"]["per_program"]["demo"]["FP"], 1)
        # EV withheld: denominator unreliable
        self.assertIsNone(d["ev"]["total"])
        warnings = " ".join(f["warning"] for f in d["flags"])
        self.assertIn("unknown/malformed cost", warnings)

    def test_empty_cost_cell_is_unknown(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 |  | fact | |",
        ]))
        d = run_json(path)
        self.assertEqual(d["spend"]["unknown_cost_rows"], 1)
        self.assertIsNone(d["ev"]["total"])

    def test_zero_cost_is_a_real_zero(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 0.00 | fact | |",
        ]))
        d = run_json(path)
        self.assertEqual(d["spend"]["unknown_cost_rows"], 0)
        self.assertEqual(d["spend"]["total_usd"], 0.0)

    def test_wrong_width_rows_are_counted(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 5.00 | finding | F-1 |",
            "| 2026-01-01 | demo | truncated-row |",
        ]))
        d = run_json(path)
        self.assertEqual(d["spend"]["skipped_rows"], 1)
        warnings = " ".join(f["warning"] for f in d["flags"])
        self.assertIn("wrong column count", warnings)


class TestPayouts(unittest.TestCase):
    def test_pending_payout_not_counted_as_paid(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 5.00 | finding | F-1 |",
            PAYOUT_HDR,
            "| 2026-01-02 | demo | F-1 | submitted | 100 |",
        ]))
        d = run_json(path)
        self.assertEqual(d["ev"]["payout_usd"], 0.0)
        self.assertEqual(len(d["pipeline"]), 1)

    def test_paid_corrected_to_duplicate_not_counted(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 5.00 | finding | F-1 |",
            PAYOUT_HDR,
            "| 2026-01-02 | demo | F-1 | paid | 1500 |",
            "| 2026-01-03 | demo | F-1 | duplicate | 0 |",
        ]))
        d = run_json(path)
        self.assertEqual(d["ev"]["payout_usd"], 0.0)

    def test_real_paid_counts_and_ev_computes(self):
        path = write_ledger("\n".join([
            INTENT_HDR,
            "| 2026-01-01 | demo | int-1 | hunt-idor | opus | 1000 | 500 | 5.00 | finding | F-1 |",
            PAYOUT_HDR,
            "| 2026-01-02 | demo | F-1 | paid | 1500 |",
        ]))
        d = run_json(path)
        self.assertEqual(d["ev"]["payout_usd"], 1500.0)
        self.assertEqual(d["ev"]["total"], 300.0)
        self.assertTrue(d["ev"]["reliable"])

    def test_estimated_suffix_still_parses(self):
        amt, est = ledger.money("3.62e")
        self.assertEqual(amt, 3.62)
        self.assertTrue(est)


if __name__ == "__main__":
    unittest.main(verbosity=2)
