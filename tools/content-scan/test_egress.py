#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "scan", Path(__file__).with_name("scan.py"))
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)


def rules(text):
    return {h["rule"] for h in scan.egress_scan(text)}


class EgressRegressionTests(unittest.TestCase):
    def test_unresolved_reference_image_is_flagged(self):
        self.assertIn("egress-external-image-ref", rules("![x][missing]"))

    def test_long_url_blob_is_flagged(self):
        blob = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz"
        self.assertIn("egress-url-blob", rules("https://collector.example/?d=" + blob))

    def test_relative_image_is_not_remote_egress(self):
        self.assertNotIn("egress-external-image", rules("![diagram](./diagram.png)"))


if __name__ == "__main__":
    unittest.main()
