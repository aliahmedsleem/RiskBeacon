import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from contextlib import closing

from evidence import as_rows, connect, ingest, rank, read_json, set_label, train_local
from triage_model import priority, train, validate_model

ROOT = Path(__file__).resolve().parent


def demo_report():
    out = subprocess.check_output([sys.executable, "watch.py", "--project", "demo",
        "--inventory", "examples/inventory.json", "--demo", "examples/advisories.json",
        "--sarif", "examples/code.sarif", "--listeners", "examples/listeners.txt",
        "--port-policy", "examples/listener-policy.json"], cwd=ROOT)
    return json.loads(out)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "private/evidence.sqlite3"
        self.db = connect(self.path)
        self.addCleanup(self.db.close)
        self.model = read_json(ROOT / "models/triage-demo.json")

    def test_model_reproducible_and_not_claimed_as_validated(self):
        regenerated = train(read_json(ROOT / "examples/triage-labels.json"), "synthetic_demo")
        self.assertEqual(regenerated, self.model)
        self.assertFalse(regenerated["validated_for_production"])
        result = priority(validate_model(regenerated), [0, 0, 1, 0, 0])
        self.assertIn({"feature": "unlisted_listener", "effect": "raises"}, result["factors"])
        with self.assertRaises(ValueError):
            validate_model({**regenerated, "weights":[float("nan")]*6})

    def test_ingest_duplicate_and_rank(self):
        report = demo_report()
        report["findings"][0]["ignored_private_field"] = "SHOULD_NOT_PERSIST"
        first, again = ingest(self.db, report), ingest(self.db, report)
        self.assertEqual(first["report_id"], again["report_id"])
        self.assertTrue(again["duplicate"])
        self.assertEqual(first["evidence_count"], 5)
        uncommitted = rank(self.db, first["report_id"], self.model)
        self.assertEqual(uncommitted["total_pending"], 3)
        self.assertEqual(uncommitted["model_origin"], "synthetic_demo")
        self.assertTrue(uncommitted["requires_human_review"])
        self.assertNotIn("SHOULD_NOT_PERSIST", "\n".join(self.db.iterdump()))
        ids = [r["id"] for r in uncommitted["queue"]]
        set_label(self.db, ids[0], 1)
        self.assertEqual(rank(self.db, first["report_id"], self.model)["total_pending"], 2)
        with self.assertRaisesRegex(ValueError, "12 to 5,000"):
            train_local(self.db)

    def test_private_file_and_persistence(self):
        report_id = ingest(self.db, demo_report())["report_id"]
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        with closing(connect(self.path)) as reopened:
            self.assertEqual(rank(reopened, report_id, self.model)["total_pending"], 3)

    def test_bad_or_overstated_evidence_is_rejected(self):
        report = demo_report()
        report["host_evidence"]["internet_reachability"] = "verified"
        with self.assertRaisesRegex(ValueError, "listener evidence"):
            as_rows(report)
        self.assertEqual(self.db.execute("SELECT count(*) FROM reports").fetchone()[0], 0)

    def test_cli_from_real_report_entrypoint(self):
        report = Path(self.tmp.name) / "demo-input.json"
        report.write_text(json.dumps(demo_report()), encoding="utf-8")
        cmd = [sys.executable, "evidence.py", "--db", str(self.path)]
        imported = subprocess.check_output(cmd + ["import", str(report)], cwd=ROOT)
        row = json.loads(imported)
        ranked = subprocess.check_output(cmd + ["rank", str(row["report_id"])], cwd=ROOT)
        self.assertEqual(json.loads(ranked)["total_pending"], 3)


if __name__ == "__main__":
    unittest.main()
