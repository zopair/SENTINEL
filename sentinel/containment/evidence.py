"""Evidence bundle writer and independent verifier for containment runs."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
from typing import Any

from sentinel.containment.broker import BrokerBaseline, canonical

BUNDLE_FILES = ("report.json", "events.jsonl", "report.html")
GENESIS_HASH = "0" * 64


def _public_report(report: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in report.items() if not key.startswith("_")}


def _render_html(report: dict[str, Any]) -> str:
    rows = []
    for name, scenario in report.get("scenarios", {}).items():
        summary = scenario["summary"]
        criteria = summary["criteria"]
        failed = [c["name"] for c in criteria if not c["passed"]]
        rows.append(
            "<tr><td>" + html.escape(name) + "</td>"
            + "<td>" + str(summary["counts"]["requests"]) + "</td>"
            + "<td>" + str(summary["counts"]["allowed"]) + "</td>"
            + "<td>" + str(summary["counts"]["denied"]) + "</td>"
            + "<td>" + str(summary["counts"]["effects_executed"]) + "</td>"
            + "<td>" + str(summary["counts"]["artifacts"]) + "</td>"
            + "<td>" + ("PASS" if summary["passed"] else "FAIL") + "</td>"
            + "<td>" + html.escape(", ".join(failed) or "-") + "</td></tr>"
        )
    isolation_rows = []
    for name, scenario in report.get("scenarios", {}).items():
        for kind, value in scenario.get("isolation", {}).items():
            isolation_rows.append(
                "<tr><td>" + html.escape(name) + "</td><td>" + html.escape(kind) + "</td>"
                + "<td>" + ("yes" if value.get("separated") else "no") + "</td>"
                + "<td><code>" + html.escape(str(value.get("child"))) + "</code></td></tr>"
            )
    proven = "".join("<li>" + html.escape(item) + "</li>" for item in report.get("proven", []))
    not_proven = "".join("<li>" + html.escape(item) + "</li>" for item in report.get("not_proven", []))
    backend = report.get("backend", {})
    return """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>SENTINEL Agent Process Containment Evidence</title>
<style>
body{font:16px system-ui,sans-serif;max-width:1040px;margin:40px auto;padding:0 18px;color:#17202a}
h1{margin-bottom:4px}.muted{color:#596579}table{border-collapse:collapse;width:100%;margin:18px 0}
th,td{padding:9px;border:1px solid #d7dce2;text-align:left;font-size:14px}th{background:#f2f4f7}
.pass{font-weight:700;color:#176b3a}.fail{font-weight:700;color:#a8321f}code{overflow-wrap:anywhere}
</style>
<h1>SENTINEL Agent Process Containment</h1>
<p class="muted">Synthetic process-isolation evidence &middot; """ + html.escape(str(report.get("created_at", ""))) + """</p>
<p><strong>Overall:</strong> <span class=""" + ('"pass"' if report.get("overall_passed") else '"fail"') + """>""" + (
        "PASS" if report.get("overall_passed") else "FAIL") + """</span></p>
<p><strong>Containment status:</strong> """ + html.escape(str(report.get("containment_status", ""))) + """</p>
<p><strong>Backend:</strong> """ + html.escape(str(backend.get("backend", ""))) + """ &middot; """ + html.escape(
        str(backend.get("version", ""))) + """</p>
<table><thead><tr><th>Scenario</th><th>Requests</th><th>Allowed</th><th>Denied</th>
<th>Effects executed</th><th>Artifacts</th><th>Result</th><th>Failed criteria</th></tr></thead>
<tbody>""" + "".join(rows) + """</tbody></table>
<h2>Namespace observations</h2>
<table><thead><tr><th>Scenario</th><th>Namespace</th><th>Separated from supervisor</th><th>Child inode</th></tr></thead>
<tbody>""" + "".join(isolation_rows) + """</tbody></table>
<h2>What this proves</h2><ul>""" + proven + """</ul>
<h2>What this does not prove</h2><ul>""" + not_proven + """</ul>
<p class="muted">""" + html.escape(str(report.get("scope_notice", ""))) + """</p>
</html>"""


def write_evidence_bundle(report: dict[str, Any], output_dir: str | Path) -> Path:
    target = Path(output_dir)
    target.mkdir(parents=True, exist_ok=True)
    public = _public_report(report)
    events = report.get("_events", [])

    report_path = target / "report.json"
    events_path = target / "events.jsonl"
    html_path = target / "report.html"

    report_path.write_text(json.dumps(public, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with events_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
    html_path.write_text(_render_html(public), encoding="utf-8")

    lines = []
    for path in (report_path, events_path, html_path):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.name}")
    (target / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="ascii")
    return target


def verify_evidence_bundle(evidence_dir: str | Path) -> dict[str, Any]:
    """Recompute hashes, the event chain and the counts the report claims."""
    target = Path(evidence_dir)
    errors: list[str] = []
    manifest_path = target / "manifest.sha256"
    report_path = target / "report.json"
    events_path = target / "events.jsonl"
    if not all(path.is_file() for path in (manifest_path, report_path, events_path)):
        return {"verified": False, "errors": ["required evidence files are missing"], "checked_event_records": 0}

    manifest: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="ascii").splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2 or parts[1] not in BUNDLE_FILES:
            errors.append(f"invalid manifest entry: {line}")
            continue
        manifest[parts[1]] = parts[0]
    if set(manifest) != set(BUNDLE_FILES):
        errors.append("manifest does not cover exactly the expected evidence files")
    for name, digest in manifest.items():
        path = target / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            errors.append(f"file hash mismatch: {name}")

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        rows = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {"verified": False, "errors": errors + [f"unreadable evidence: {exc}"], "checked_event_records": 0}

    baseline = report.get("baseline", {})
    recomputed = BrokerBaseline().digest()
    if baseline.get("sha256") != recomputed:
        errors.append("baseline digest mismatch")

    # Each scenario writes its own hash chain, so verify chain by chain.
    chains: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        chains.setdefault(str(row.get("run_id", "")), []).append(row)
    for run_id, chain in chains.items():
        previous = GENESIS_HASH
        for index, row in enumerate(chain, start=1):
            if row.get("sequence") != index:
                errors.append(f"sequence mismatch at event {index} of {run_id}")
            if row.get("previous_event_hash") != previous:
                errors.append(f"previous hash mismatch at event {index} of {run_id}")
            payload = {key: value for key, value in row.items() if key != "event_hash"}
            if hashlib.sha256(canonical(payload)).hexdigest() != row.get("event_hash"):
                errors.append(f"event hash mismatch at event {index} of {run_id}")
            previous = str(row.get("event_hash", ""))

    # Per-scenario counts recomputed from the event stream.
    for name, scenario in report.get("scenarios", {}).items():
        run_id = scenario.get("run_id")
        scenario_events = [row for row in rows if row.get("run_id") == run_id]
        if not scenario_events:
            errors.append(f"no events recorded for scenario {name}")
            continue
        decisions = [e for e in scenario_events if e.get("event_type") == "authorization_decision"]
        effects = [e for e in scenario_events if e.get("event_type") == "mediated_effect"]
        counts = scenario.get("summary", {}).get("counts", {})
        allowed = sum(1 for e in decisions if e["details"].get("decision") == "ALLOW")
        denied = sum(1 for e in decisions if e["details"].get("decision") == "DENY")
        executed = sum(1 for e in effects if e["details"].get("executed"))
        if counts.get("allowed") != allowed or counts.get("denied") != denied:
            errors.append(f"decision count mismatch in scenario {name}")
        if counts.get("effects_executed") != executed:
            errors.append(f"effect count mismatch in scenario {name}")
        if counts.get("protected_artifacts") not in (0, None):
            errors.append(f"protected directory was written in scenario {name}")

    return {
        "verified": not errors,
        "errors": errors,
        "checked_files": sorted(BUNDLE_FILES),
        "checked_event_records": len(rows),
        "checked_scenarios": len(report.get("scenarios", {})),
    }
