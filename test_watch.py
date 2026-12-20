import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
import watch

ROOT = Path(__file__).resolve().parent
ARGV = [sys.executable, "watch.py", "--project", "demo",
        "--inventory", "examples/inventory.json", "--demo", "examples/advisories.json",
        "--sarif", "examples/code.sarif"]

class WatchTests(unittest.TestCase):
    def invoke(self, extra=()):
        return subprocess.run([*ARGV, *extra], cwd=ROOT, capture_output=True, text=True)

    def test_demo_and_classification(self):
        run = self.invoke()
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertFalse(report["coverage"]["live_endpoints_checked"])
        self.assertEqual({f["kind"] for f in report["findings"]},
                         {"published_version_match", "needs_review"})
        self.assertEqual(len(report["findings"]), 2)
        self.assertNotIn("Synthetic review flag", run.stdout)

    def test_repeat_and_coverage_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "base.json"
            base.write_text(self.invoke().stdout)
            comparable = self.invoke(["--baseline", str(base)])
            self.assertEqual(comparable.returncode, 0, comparable.stderr)
            self.assertEqual({f["status"] for f in json.loads(comparable.stdout)["findings"]},
                             {"unchanged"})
            report = json.loads(base.read_text())
            report["coverage"]["static_sarif"] = False
            base.write_text(json.dumps(report))
            mismatch = self.invoke(["--baseline", str(base)])
            self.assertEqual(mismatch.returncode, 2)
            self.assertEqual(mismatch.stdout, "")

    def test_external_sarif_paths_are_hidden(self):
        for uri in ("file:///etc/passwd", "../outside.py", "https://example.com/demo.py"):
            self.assertIsNone(watch.relative_location({
                "physicalLocation": {"artifactLocation": {"uri": uri}}
            })[0])

    def test_invalid_inventory_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / "negative.json"
            file.write_text(json.dumps([{"ecosystem":"PyPI","name":"example","version":">=1.0"}]))
            run = self.invoke(["--inventory", str(file)])
            self.assertEqual(run.returncode, 2)
            self.assertEqual(run.stdout, "")

    @patch("watch.build_opener")
    def test_osv_request_data_and_pagination(self, opener):
        client = opener.return_value
        first, second = MagicMock(), MagicMock()
        first.__enter__.return_value.read.return_value = b'{"vulns":[{"id":"TEST-1"}],"next_page_token":"second"}'
        second.__enter__.return_value.read.return_value = b'{"vulns":[{"id":"TEST-2"}]}'
        client.open.side_effect = [first, second]
        self.assertEqual(watch.osv_lookup("PyPI", "example", "1.0"), [{"id":"TEST-1"},{"id":"TEST-2"}])
        req1, req2 = [call.args[0] for call in client.open.call_args_list]
        self.assertEqual(req1.full_url, watch.OSV)
        self.assertEqual(json.loads(req1.data),
                         {"package":{"ecosystem":"PyPI","name":"example"},"version":"1.0"})
        self.assertEqual(json.loads(req2.data)["page_token"], "second")

    @patch("watch.build_opener")
    def test_invalid_osv_schema_never_becomes_clear_result(self, opener):
        opener.return_value.open.return_value.__enter__.return_value.read.return_value = b'{"error":"unavailable"}'
        with self.assertRaises(ValueError):
            watch.osv_lookup("PyPI", "example", "1.0")

if __name__ == "__main__":
    unittest.main()
