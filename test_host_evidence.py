import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess, run
from unittest.mock import patch
import sys

from host_evidence import binding, capture_local_listeners, parse_policy, read_listeners

ROOT = Path(__file__).resolve().parent


class HostEvidenceTests(unittest.TestCase):
    def test_bindings(self):
        self.assertEqual(binding("[::]:443"), (443, "wildcard"))
        self.assertEqual(binding("*:443"), (443, "wildcard"))
        self.assertEqual(binding("0.0.0.0:443"), (443, "wildcard"))
        self.assertEqual(binding("[::ffff:127.0.0.1]:8080"), (8080, "loopback"))
        self.assertEqual(binding("[fe80::1%eth0]:5353"), (5353, "interface"))

    def test_policy_and_redaction(self):
        result = read_listeners(ROOT / "examples/listeners.txt", {("tcp", 443)})
        self.assertEqual(result["internet_reachability"], "not_verified")
        self.assertEqual([r["policy_status"] for r in result["listeners"]],
                         ["listed", "review", "loopback_only_binding"])
        self.assertNotIn("192.0.2.10", json.dumps(result))

    def test_invalid_file_fails_without_clear_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "bad.txt"
            file.write_text("tcp LISTEN 0 0 [::]:99999 [::]:*\n")
            with self.assertRaisesRegex(ValueError, "at line 1"):
                read_listeners(file)
            file.write_text("capture failed\n")
            with self.assertRaisesRegex(ValueError, "format at line 1"):
                read_listeners(file)

    def test_invalid_policy(self):
        with self.assertRaises(ValueError):
            parse_policy([{"protocol": "udp", "port": True}])
        with self.assertRaises(ValueError):
            parse_policy([{"protocol": "https", "port": 443}])

    @patch("host_evidence.subprocess.run")
    def test_fixed_read_only_collection(self, fake_run):
        cmd = ["ss", "-H", "-lntu"]
        data = b"tcp LISTEN 0 128 [::]:443 [::]:*\n"
        fake_run.return_value = CompletedProcess(cmd, 0, stdout=data, stderr=b"")
        result = capture_local_listeners()
        self.assertEqual(result["listeners"][0]["port"], 443)
        fake_run.assert_called_once_with(cmd, capture_output=True, timeout=10, check=False)
        fake_run.return_value = CompletedProcess(cmd, 0, stdout=data, stderr=b"permission denied")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            capture_local_listeners()

    def test_cli_demo_and_compatibility(self):
        cmd = [sys.executable, "watch.py", "--project", "demo",
               "--inventory", "examples/inventory.json", "--demo", "examples/advisories.json"]
        old = run(cmd, cwd=ROOT, capture_output=True, check=True)
        self.assertNotIn("host_evidence", json.loads(old.stdout))
        new = run(cmd + ["--listeners", "examples/listeners.txt",
                         "--port-policy", "examples/listener-policy.json"],
                  cwd=ROOT, capture_output=True, check=True)
        result = json.loads(new.stdout)
        self.assertEqual(result["host_evidence"]["listeners"][0]["port"], 443)
        self.assertFalse(result["coverage"]["live_endpoints_checked"])


if __name__ == "__main__":
    unittest.main()
