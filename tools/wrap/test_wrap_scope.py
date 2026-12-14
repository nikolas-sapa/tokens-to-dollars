#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "wrap", Path(__file__).with_name("wrap.py"))
wrap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrap)


class ScopeExtractionTests(unittest.TestCase):
    def test_embedded_hosts_in_stdin_lines_are_candidates(self):
        stdin = "GET / HTTP/1.1\nHost: evil.example\nReferer: https://also-evil.example/x\n"
        cands, saw, unreadable = wrap.extract_targets(wrap.TOOLS["httpx"], [], stdin)
        self.assertTrue(saw)
        self.assertEqual(unreadable, [])
        self.assertIn("evil.example", cands)
        self.assertIn("also-evil.example", cands)

    def test_wildcard_does_not_include_apex(self):
        self.assertFalse(wrap.match("*.example.com", "example.com", subs=False))
        self.assertTrue(wrap.match("*.example.com", "api.example.com", subs=False))

    def test_existing_positional_file_is_scanned(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("https://hidden-evil.example/admin\n")
            path = fh.name
        cands, saw, unreadable = wrap.extract_targets(
            wrap.TOOLS["httpx"], ["-u", "https://in-scope.example", path], "")
        self.assertTrue(saw)
        self.assertEqual(unreadable, [])
        self.assertIn("hidden-evil.example", cands)
        self.assertIn("in-scope.example", cands)

    def test_line_hosts_dedupes_whole_token_and_embedded_match(self):
        self.assertEqual(wrap.line_hosts("evil.example"), ["evil.example"])

    def test_child_env_scrubs_secrets_and_control_vars(self):
        env = wrap.child_env()
        self.assertIn("PATH", env)
        for key in env:
            self.assertFalse(any(marker in key.upper() for marker in
                                 ("TOKEN", "SECRET", "KEY", "PROXY")),
                             key)
        self.assertNotIn("T2D_BROKER", env)

    def test_denied_status_detection_json_and_console(self):
        self.assertEqual(wrap.denied_status_in_line('{"status_code": 403}'), 403)
        self.assertEqual(wrap.denied_status_in_line('[429] https://example.com/x'), 429)
        self.assertIsNone(wrap.denied_status_in_line('{"status_code": 404}'))
        self.assertIsNone(wrap.denied_status_in_line('plain output'))


if __name__ == "__main__":
    unittest.main()
