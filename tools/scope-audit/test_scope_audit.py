#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "scope_audit", Path(__file__).with_name("audit.py"))
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

MANIFEST = {
    "authorized": ["*.example.com", "api.example.org"],
    "denied": ["excluded.example.com"],
}


class ScopeAuditTests(unittest.TestCase):
    def test_scope_precedence_deny_before_wildcard(self):
        self.assertEqual(audit.host_scope("excluded.example.com", MANIFEST), "denied")
        self.assertEqual(audit.host_scope("www.example.com", MANIFEST), "authorized")
        self.assertEqual(audit.host_scope("example.com", MANIFEST), "outside")

    def test_extract_hosts_from_verbatim_capture(self):
        text = "GET /x HTTP/1.1\nHost: www.example.com\nReferer: https://evil.example.net/x\n"
        hosts = audit.extract_hosts(text)
        self.assertIn("www.example.com", hosts)
        self.assertIn("evil.example.net", hosts)

    def test_audit_marks_out_of_scope_host_as_failure(self):
        root = Path(tempfile.mkdtemp(prefix="t2d-scope-audit-test-"))
        capture = root / "request.txt"
        capture.write_text("GET /x HTTP/1.1\nHost: evil.example.net\n", encoding="utf-8")
        result = audit.audit([str(root)], MANIFEST)
        self.assertFalse(result["passed"])
        self.assertEqual(result["worst"], "fail")
        self.assertEqual(result["hosts"][0]["scope"], "outside")


if __name__ == "__main__":
    unittest.main()
