import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("query.py")


class SearchQueriesTest(unittest.TestCase):
    def run_tool(self, rows, *args):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "QUERIES.json"
            path.write_text(json.dumps(rows), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(TOOL), "--queries", str(path), *args],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def rows(self):
        return [
            {"name": "jira", "vendor": "atlassian", "type": "product", "category": "productivity",
             "engines": [{"platform": "shodan", "queries": ['"Jira" http.title']},
                         {"platform": "censys", "queries": ["services.software.product=`Jira`"]}]},
            {"name": "dionaea", "vendor": "dionaea", "type": "honeypot",
             "engines": [{"platform": "shodan", "queries": ["port:445"]}]},
        ]

    def test_exact_product_and_platform(self):
        proc = self.run_tool(self.rows(), "--product", "JIRA", "--platform", "shodan")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["results"][0]["queries"], ['"Jira" http.title'])

    def test_type_filter_honeypot(self):
        proc = self.run_tool(self.rows(), "--type", "honeypot")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual([r["name"] for r in out["results"]], ["dionaea"])

    def test_no_match_fails_closed(self):
        proc = self.run_tool(self.rows(), "--product", "missing")
        self.assertEqual(proc.returncode, 1)

    def test_bad_shape_fails_closed(self):
        proc = self.run_tool({"not": "a list"}, "--match", "jira")
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
