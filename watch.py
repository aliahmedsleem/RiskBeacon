"""URRISE Security Watch: read-only dependency and code-alert reporting."""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, HTTPRedirectHandler, build_opener
from urllib.parse import quote
from host_evidence import capture_local_listeners, parse_policy, read_listeners

OSV = "https://api.osv.dev/v1/query"
MAX_BYTES = 10 * 1024 * 1024
PACKAGE_NAMES = {
    "PyPI": re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}"),
    "npm": re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]{1,200}"),
}
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+!-]{0,99}")
# Do not follow redirects away from the fixed advisory endpoint.
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def read_json(file):
    with file.open("rb") as f:
        return read_limited(f)

def read_limited(stream):
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("JSON exceeds the 10 MiB limit")
    return json.loads(data)

def inventory(path):
    rows = read_json(path)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 500:
        raise ValueError("Inventory must contain 1 to 500 pinned dependencies")
    result = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"ecosystem", "name", "version"}:
            raise ValueError("Each dependency needs ecosystem, name and exact version")
        eco, name, version = (row[key] for key in ("ecosystem", "name", "version"))
        if not all(isinstance(x, str) for x in (eco, name, version)):
            raise ValueError("Dependency fields must be strings")
        if eco not in PACKAGE_NAMES or not PACKAGE_NAMES[eco].fullmatch(name) or not VERSION.fullmatch(version):
            raise ValueError("Unsupported ecosystem, package name or version")
        if not re.match(r"[vV]?[0-9]", version):
            raise ValueError("Use a pinned numeric version, not a tag")
        if eco == "PyPI":
            name = re.sub(r"[-_.]+", "-", name).lower()
        result.add((eco, name, version))
    return sorted(result)

def osv_lookup(eco, name, version):
    records = []
    seen = set()
    request_data = {"package": {"ecosystem": eco, "name": name}, "version": version}
    opener = build_opener(NoRedirect())
    for _ in range(20):
        req = Request(OSV, data=json.dumps(request_data).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
        with opener.open(req, timeout=15) as response:
            page = read_limited(response)
        if not isinstance(page, dict) or not set(page) <= {"vulns", "next_page_token"}:
            raise ValueError("Unexpected OSV response")
        found = page.get("vulns", [])
        if not isinstance(found, list):
            raise ValueError("Invalid OSV advisory list")
        records.extend(found)
        token = page.get("next_page_token")
        if not token:
            return records
        if not isinstance(token, str) or token in seen:
            raise ValueError("Invalid OSV pagination")
        seen.add(token)
        request_data["page_token"] = token
    raise ValueError("OSV pagination limit exceeded; analysis incomplete")

def advisory_findings(deps, lookup):
    findings = []
    for eco, name, version in deps:
        grouped = {}
        for record in lookup(eco, name, version):
            advisory = record["id"]
            if not isinstance(advisory, str) or not advisory:
                raise ValueError("Invalid advisory ID")
            if record.get("withdrawn"):
                continue
            aliases = {x for x in record.get("aliases", []) if isinstance(x, str)}
            ids = {advisory, *aliases}
            overlapping = [key for key, value in grouped.items() if value & ids]
            for key in overlapping:
                ids |= grouped.pop(key)
            grouped[sorted(ids)[0]] = ids
        for ids in grouped.values():
            advisory = min(ids, key=lambda x: (not x.startswith("CVE-"), x))
            findings.append({
                "key": json.dumps(["advisory", eco, name, advisory]),
                "kind": "published_version_match", "package": name,
                "ecosystem": eco, "version": version, "advisory": advisory,
                "related_ids": sorted(ids),
                "reference": "https://osv.dev/vulnerability/" + quote(advisory, safe=""),
                "next_step": "Review the advisory and verify a fixed release before updating."
            })
    return findings

def relative_location(location):
    physical = location.get("physicalLocation", {})
    uri = physical.get("artifactLocation", {}).get("uri")
    # Accept repo-relative paths only; never open paths referenced by results.
    path = None
    if isinstance(uri, str) and len(uri) <= 400 and not re.search(r"[:\\%?#\x00-\x1f]", uri):
        if uri and not uri.startswith("/") and ".." not in uri.split("/") and uri != ".":
            path = uri.removeprefix("./")
    line = physical.get("region", {}).get("startLine")
    return path, line if type(line) is int and line > 0 else None

def static_findings(sarif_file):
    document = read_json(sarif_file)
    if document.get("version") != "2.1.0" or not isinstance(document.get("runs"), list) or not document["runs"]:
        raise ValueError("Expected SARIF 2.1.0 with at least one run")
    out = {}
    for run in document["runs"]:
        driver = run["tool"]["driver"]["name"][:100]
        if not driver or any(i.get("executionSuccessful") is False for i in run.get("invocations", [])):
            raise ValueError("SARIF reports a failed analysis")
        for finding in run.get("results", []):
            if finding.get("kind", "fail") != "fail":
                continue
            if any(x.get("status") == "accepted" for x in finding.get("suppressions", [])):
                continue
            rule = finding.get("ruleId", "unknown")[:150]
            path, line = relative_location(next(iter(finding.get("locations", [])), {}))
            fingerprints = finding.get("partialFingerprints", {})
            fingerprint = fingerprints.get("primaryLocationLineHash") if isinstance(fingerprints, dict) else None
            if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-zA-Z0-9:_-]{1,150}", fingerprint):
                fingerprint = None
            key = json.dumps(["static", driver, rule, path, fingerprint or line])
            out[key] = {
                "key": key, "kind": "needs_review", "rule": rule, "source": driver,
                "path": path, "line": line,
                "next_step": "Verify the finding against the source and record the disposition."
            }
    return list(out.values())

def build_report(project, deps, lookup, sarif_file=None, baseline=None, demo=False):
    findings = advisory_findings(deps, lookup)
    if sarif_file is not None:
        findings += static_findings(sarif_file)
    coverage = {"advisories": "synthetic" if demo else "OSV", "static_sarif": sarif_file is not None,
                "live_endpoints_checked": False, "dependency_count": len(deps)}
    if baseline is not None:
        base_coverage = baseline.get("coverage", {})
        if baseline.get("schema_version") != 1 or baseline.get("project") != project or any(
            base_coverage.get(k) != coverage[k] for k in ("advisories", "static_sarif")
        ):
            raise ValueError("Baseline mismatch: compare the same project and scan sources")
        old = {f["key"]: {k: v for k, v in f.items() if k != "status"} for f in baseline["findings"]}
    else:
        old = {}
    findings.sort(key=lambda f: (f["kind"], f["key"], f.get("version", "")))
    for f in findings:
        # Version is part of the key to keep parallel installed versions separate.
        if f["kind"] == "published_version_match":
            f["key"] = json.dumps([f["key"], f["version"]])
        previous = old.get(f["key"])
        f["status"] = ("initial" if baseline is None else "new" if previous is None
                       else "unchanged" if previous == f else "updated")
    return {"schema_version": 1, "project": project,
            "generated_at": datetime.now(timezone.utc).isoformat(), "coverage": coverage,
            "comparison_enabled": baseline is not None,
            "findings": findings}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--sarif", type=Path, help="Results from an existing authorized static scan")
    parser.add_argument("--baseline", type=Path)
    host_inputs = parser.add_mutually_exclusive_group()
    host_inputs.add_argument("--listeners", type=Path, help="Local Linux ss -H -lntu text snapshot")
    host_inputs.add_argument("--local-listeners", action="store_true", help="Read the current Linux machine; no network probes")
    parser.add_argument("--port-policy", type=Path, help="JSON allowlist for non-loopback listeners; no firewall changes")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--osv", action="store_true", help="Send only package names and versions to OSV")
    modes.add_argument("--demo", type=Path, help="Read synthetic fixture; no network")
    args = parser.parse_args(argv)
    try:
        if args.port_policy and not (args.listeners or args.local_listeners):
            raise ValueError("--port-policy requires a local listener evidence option")
        policy = parse_policy(read_json(args.port_policy)) if args.port_policy else None
        host = capture_local_listeners(policy) if args.local_listeners else (
            read_listeners(args.listeners, policy) if args.listeners else None)
        deps = inventory(args.inventory)
        if args.demo is not None:
            data = read_json(args.demo)
            lookup = lambda e, n, v: data.get(f"{e}:{n}:{v}", [])
        else:
            lookup = osv_lookup
        prior = read_json(args.baseline) if args.baseline else None
        result = build_report(args.project, deps, lookup, args.sarif, prior, args.demo is not None)
        if host is not None:
            result["host_evidence"] = host
        print(json.dumps(result, indent=2, ensure_ascii=True))
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as e:
        print(f"Scan incomplete: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
