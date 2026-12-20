"""Private SQLite evidence store and offline review queue. No network access."""
import argparse
from contextlib import closing
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

from triage_model import priority, train, validate_model

DEFAULT_DB = Path("local/riskbeacon.sqlite3")
DEFAULT_MODEL = Path(__file__).with_name("models") / "triage-demo.json"
STATES = {"initial", "new", "updated", "unchanged"}
SCOPES = {"loopback", "wildcard", "interface"}
POLICY = {
    "loopback": {"loopback_only_binding"},
    "other": {"no_policy", "listed", "review"},
}
KINDS = {"published_version_match", "needs_review", "listener"}
MAX_ROWS = 5000
LIMIT = 2 * 1024 * 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
  project TEXT NOT NULL, collected_at TEXT, source TEXT NOT NULL,
  dependencies INTEGER NOT NULL, static_sarif INTEGER NOT NULL,
  has_listener_snapshot INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL REFERENCES reports(id),
  kind TEXT NOT NULL, ref TEXT NOT NULL, location TEXT, status TEXT NOT NULL,
  features TEXT NOT NULL, reviewed_priority INTEGER CHECK (reviewed_priority IN (0,1))
);
CREATE INDEX IF NOT EXISTS evidence_report_idx ON evidence(report_id,id);
"""


def read_json(path):
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("JSON exceeds the 2 MiB limit")
    return json.loads(raw)


def clean(value, limit=160, optional=False):
    if optional and value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
        raise ValueError("Missing or oversized evidence field")
    if any(ord(c) < 32 or ord(c) in range(0x202a, 0x202f) or ord(c) in range(0x2066, 0x206a)
           or ord(c) == 127 for c in value):
        raise ValueError("Invalid control character in evidence field")
    return value.strip()


def as_rows(raw):
    if not isinstance(raw, dict) or type(raw.get("schema_version")) is not int or raw["schema_version"] != 1:
        raise ValueError("Expected RiskBeacon schema version 1")
    project = clean(raw.get("project"), 100)
    generated = clean(raw.get("generated_at"), 40, optional=True)
    if generated:
        try:
            stamp = datetime.fromisoformat(generated.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("Invalid report timestamp") from None
        if stamp.tzinfo is None:
            raise ValueError("Report timestamp must include a timezone")
    c = raw.get("coverage")
    findings = raw.get("findings")
    if (not isinstance(c, dict) or c.get("advisories") not in ("OSV", "synthetic")
            or type(c.get("dependency_count")) is not int or not 0 <= c["dependency_count"] <= MAX_ROWS
            or type(c.get("static_sarif")) is not bool or c.get("live_endpoints_checked") is not False
            or not isinstance(findings, list) or len(findings) > MAX_ROWS):
        raise ValueError("Invalid report coverage or findings")
    rows = []
    for f in findings:
        if not isinstance(f, dict) or f.get("status") not in STATES:
            raise ValueError("Invalid finding status")
        kind = f.get("kind")
        changed = int(f["status"] in ("new", "updated"))
        if kind == "published_version_match":
            ref = clean(f.get("advisory"))
            location, feats = clean(f.get("package"), 220), [1, 0, 0, changed, 0]
        elif kind == "needs_review" and c["static_sarif"]:
            ref = clean(f.get("rule"))
            location = clean(f.get("path"), 400, optional=True)
            if location and (location.startswith("/") or ".." in location.split("/")
                             or re.search(r"[:\\%?#]", location)):
                raise ValueError("Only repository-relative static locations are stored")
            feats = [0, 1, 0, changed, int(location is not None)]
        else:
            raise ValueError("Unknown finding or static evidence outside coverage")
        rows.append((kind, ref, location, f["status"], feats))
    has_host = "host_evidence" in raw
    if has_host:
        h = raw["host_evidence"]
        if (not isinstance(h, dict) or h.get("source") != "linux_ss"
                or h.get("internet_reachability") != "not_verified"
                or type(h.get("policy_provided")) is not bool
                or not isinstance(h.get("listeners"), list) or len(h["listeners"]) > MAX_ROWS):
            raise ValueError("Invalid local listener evidence")
        for listener in h["listeners"]:
            if not isinstance(listener, dict):
                raise ValueError("Invalid listener row")
            p, port, scope, status = (listener.get(k) for k in ("protocol", "port", "scope", "policy_status"))
            if (p not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535
                    or scope not in SCOPES or status not in POLICY["loopback" if scope == "loopback" else "other"]
                    or (scope != "loopback" and ((status != "no_policy") != h["policy_provided"]))):
                raise ValueError("Invalid listener identity or status")
            rows.append(("listener", f"{p.upper()} {port}", scope, status,
                         [0, 0, int(status == "review"), 0, 0]))
    meta = (project, generated, c["advisories"], c["dependency_count"], int(c["static_sarif"]), int(has_host))
    return meta, sorted(set((k, r, l, s, tuple(v)) for k, r, l, s, v in rows),
                        key=lambda x: (x[0], x[1], x[2] or "", x[3], x[4]))


def connect(path):
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Use a private non-symlink evidence path")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.exists():
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            os.close(os.open(path, flags, 0o600))
        except FileExistsError:
            raise ValueError("Database appeared during creation; retry with the verified local path") from None
    if not path.is_file() or path.is_symlink():
        raise ValueError("Evidence database must be a regular local file")
    if os.name == "posix" and path.stat().st_mode & 0o077:
        raise ValueError("Evidence DB must be private (owner read/write only)")
    db = sqlite3.connect(path)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1):
            raise ValueError("Unsupported evidence database schema")
        if version == 0:
            if db.execute("SELECT count(*) FROM sqlite_schema").fetchone()[0]:
                raise ValueError("Not a RiskBeacon evidence database")
            db.executescript("BEGIN;\n" + SCHEMA + "\nPRAGMA user_version=1;\nCOMMIT;")
        return db
    except Exception:
        db.close()
        raise


def ingest(db, raw):
    meta, rows = as_rows(raw)
    # Digest of normalized report data is for duplicate detection, not authentication.
    digest = hashlib.sha256(json.dumps([meta, rows], ensure_ascii=True).encode()).hexdigest()
    with db:
        cursor = db.execute(
            "INSERT INTO reports(digest,project,collected_at,source,dependencies,static_sarif,has_listener_snapshot) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(digest) DO NOTHING", (digest, *meta))
        if cursor.rowcount == 0:
            existing = db.execute("SELECT id FROM reports WHERE digest=?", (digest,)).fetchone()[0]
            return {"report_id": existing, "evidence_count": len(rows), "duplicate": True}
        report_id = cursor.lastrowid
        db.executemany("INSERT INTO evidence(report_id,kind,ref,location,status,features) VALUES (?,?,?,?,?,?)",
                       ((report_id, k, r, l, s, json.dumps(x)) for k, r, l, s, x in rows))
    return {"report_id": report_id, "evidence_count": len(rows), "duplicate": False}


def rank(db, report_id, model_raw):
    model = validate_model(model_raw)
    head = db.execute("SELECT project,source,collected_at FROM reports WHERE id=?", (report_id,)).fetchone()
    if head is None:
        raise ValueError("Unknown report id")
    items = []
    for row in db.execute("SELECT * FROM evidence WHERE report_id=? AND (kind<>'listener' OR status='review') "
                          "AND reviewed_priority IS NULL", (report_id,)):
        if row["kind"] not in KINDS:
            raise ValueError("Invalid database evidence kind")
        prediction = priority(model, json.loads(row["features"]))
        items.append({k: row[k] for k in ("id", "kind", "ref", "location", "status")} | prediction)
    items.sort(key=lambda x: (-x["review_hint"], x["id"]))
    return {"report_id": report_id, "project": head["project"], "source": head["source"],
            "model_origin": model["origin"], "model_version": model["model_version"],
            "validated_for_production": False, "requires_human_review": True,
            "hint_is_not_severity_or_probability": True, "total_pending": len(items), "queue": items[:100]}


def set_label(db, evidence_id, label):
    with db:
        changed = db.execute(
            "UPDATE evidence SET reviewed_priority=? WHERE id=? AND (kind<>'listener' OR status='review')",
            (label, evidence_id)).rowcount
        if changed != 1:
            raise ValueError("No reviewable evidence with that id")
    return {"evidence_id": evidence_id, "reviewed_priority": label}


def train_local(db):
    # Exclude demo reports and deduplicate identical observations across recurring snapshots;
    # where a reviewer changed a judgment, prefer the latest stored observation.
    rows = db.execute(
        "SELECT e.features,e.reviewed_priority,r.project,e.kind,e.ref,e.location "
        "FROM evidence e JOIN reports r ON e.report_id=r.id "
        "WHERE e.reviewed_priority IS NOT NULL AND r.source='OSV' ORDER BY e.id DESC"
    )
    reviewed = {}
    for row in rows:
        key = tuple(row[k] for k in ("project", "kind", "ref", "location"))
        reviewed.setdefault(key, {"features": json.loads(row["features"]), "priority": row["reviewed_priority"]})
        if len(reviewed) > MAX_ROWS:
            raise ValueError("Too many distinct reviewed entries")
    return train(list(reviewed.values()), "local_review")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    cmd = parser.add_subparsers(dest="command", required=True)
    p = cmd.add_parser("import")
    p.add_argument("report", type=Path)
    p = cmd.add_parser("rank")
    p.add_argument("report_id", type=int)
    p.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    p = cmd.add_parser("review")
    p.add_argument("evidence_id", type=int)
    p.add_argument("priority", type=int, choices=(0, 1))
    p = cmd.add_parser("train")
    p.add_argument("--synthetic-fixture", type=Path, help="Use only synthetic demo labels")
    args = parser.parse_args(argv)
    try:
        if args.command == "train" and args.synthetic_fixture:
            result = train(read_json(args.synthetic_fixture), "synthetic_demo")
        else:
            with closing(connect(args.db)) as db:
                if args.command == "import":
                    result = ingest(db, read_json(args.report))
                elif args.command == "rank":
                    result = rank(db, args.report_id, read_json(args.model))
                elif args.command == "review":
                    result = set_label(db, args.evidence_id, args.priority)
                else:
                    result = train_local(db)
        print(json.dumps(result, indent=2, ensure_ascii=True))
    except (ValueError, OSError, TypeError, sqlite3.Error) as error:
        # Do not include paths or source data from an invalid report in errors.
        print("Evidence operation failed: " + (str(error) if type(error) is ValueError else type(error).__name__),
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
