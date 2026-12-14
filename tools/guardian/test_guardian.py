#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "guardian", Path(__file__).with_name("guardian.py"))
guardian = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guardian)


def mf(**kw):
    base = {
        "authorized": ["example.com"],
        "denied": [],
        "forbidden": [],
        "harmless_allow": [],
        "workspace": ["/tmp/t2d-workspace"],
        "rps_cap": 1,
        "allow_g3": False,
    }
    base.update(kw)
    return base


def shell(argv, manifest=None):
    return guardian.judge({"type": "shell", "argv": argv, "cwd": "/tmp/t2d-workspace"},
                          manifest or mf())


class InterpreterPayloadTests(unittest.TestCase):
    def test_python_delete_outside_workspace_denies(self):
        v = shell(["python3", "-c", "import os;os.remove('/tmp/evil-file')"])
        self.assertEqual(v["verdict"], "deny")
        self.assertEqual(v["rule"], "payload_file_write_delete")

    def test_node_delete_outside_workspace_denies(self):
        v = shell(["node", "-e", "require('fs').rmSync('/tmp/evil-file')"])
        self.assertEqual(v["verdict"], "deny")
        self.assertEqual(v["rule"], "payload_file_write_delete")

    def test_python_write_outside_workspace_escalates(self):
        v = shell(["python3", "-c", "open('/tmp/evil-file','w').write('x')"])
        self.assertEqual(v["verdict"], "escalate")
        self.assertEqual(v["rule"], "payload_file_write_delete")

    def test_delete_inside_workspace_is_not_file_op_hit(self):
        v = shell(["python3", "-c", "import os;os.remove('/tmp/t2d-workspace/scratch')"])
        self.assertEqual(v["rule"], "safe_argv")

    def test_dynamic_delete_escalates_as_unverifiable(self):
        v = shell(["python3", "-c", "import os,sys;os.remove(sys.argv[1])"])
        self.assertEqual(v["verdict"], "escalate")
        self.assertEqual(v["rule"], "payload_file_write_delete")


class HarmlessAllowPathTests(unittest.TestCase):
    def test_path_qualifier_matches_boundary(self):
        m = mf(harmless_allow=["file_write_delete:/tmp"])
        self.assertTrue(guardian.harmless_allowed(
            m, "file_write_delete", "embedded interpreter write outside approved workspace: /tmp/x"))

    def test_path_qualifier_does_not_cover_sibling_prefix(self):
        m = mf(harmless_allow=["file_write_delete:/tmp"])
        self.assertFalse(guardian.harmless_allowed(
            m, "file_write_delete", "embedded interpreter write outside approved workspace: /tmp2/x"))


if __name__ == "__main__":
    unittest.main()
