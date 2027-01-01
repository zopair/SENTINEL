"""Validate the JSONL history records with the standard library only.

Usage:
    python scripts/validate_history.py docs/history

Exit status is 0 only when every record in every file satisfies
docs/history/schema.md. A record that cannot be checked is a failure, not a
warning: the point of the files is that a claim in them is traceable.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

FILES = ("execution_history.jsonl", "incident_history.jsonl", "decision_history.jsonl")
PREFIX = {"execution_history.jsonl": "exec", "incident_history.jsonl": "inc",
          "decision_history.jsonl": "adr"}
PHASES = {"engine", "phase-one-deviation", "phase-two-containment", "hardening",
          "docker-backends", "remediation", "release-readiness"}
COMMON = {
    "record_id": str, "timestamp": str, "phase": str, "summary": str, "source_url": str,
    "recorded_at": str, "supersedes": (str, type(None)),
}
EXTRA = {
    "execution_history.jsonl": {
        "environment": str, "command": str, "purpose": str, "result": str, "tests": list,
        "files": list, "commit": str, "commit_url": str, "ci_run_url": str, "ci_job": str,
        "evidence": list, "tool_versions": dict,
    },
    "incident_history.jsonl": {
        "severity": str, "symptom": str, "cause": str, "detection": str, "resolution": str,
        "resolved": bool,
    },
    "decision_history.jsonl": {
        "decision": str, "alternatives": list, "rationale": str, "consequences": str,
        "adr": (str, type(None)),
    },
}
ENUMS = {
    "environment": {"local", "github-actions", "bubblewrap", "podman", "docker",
                    "docker-userns-remap", "Not Available"},
    "result": {"success", "failure", "expected-failure", "not-available", "Not Available"},
    "severity": {"low", "medium", "high", "Not Available"},
}
ID_PATTERN = re.compile(r"^[a-z]+-[0-9]{4}$")
TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
NOT_AVAILABLE = "Not Available"


def _check_timestamp(value: str) -> bool:
    return value == NOT_AVAILABLE or bool(TIMESTAMP_PATTERN.match(value))


def validate_file(path: Path) -> tuple[list[str], int]:
    errors: list[str] = []
    name = path.name
    if not path.is_file():
        return [f"{name}: file is missing"], 0
    seen: dict[str, int] = {}
    records: list[tuple[int, dict[str, Any]]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{name} line {number}: not valid JSON ({exc.msg})")
            continue
        if not isinstance(record, dict):
            errors.append(f"{name} line {number}: a record must be a JSON object")
            continue
        records.append((number, record))

    for number, record in records:
        where = f"{name} line {number}"
        required = dict(COMMON)
        required.update(EXTRA[name])
        for field, kind in required.items():
            if field not in record:
                errors.append(f"{where}: missing field {field}")
                continue
            if not isinstance(record[field], kind) or isinstance(record[field], bool) and kind is not bool:
                errors.append(f"{where}: field {field} has the wrong type")
        record_id = record.get("record_id")
        if isinstance(record_id, str):
            if not ID_PATTERN.match(record_id):
                errors.append(f"{where}: record_id {record_id!r} is not of the form <prefix>-0000")
            elif not record_id.startswith(PREFIX[name] + "-"):
                errors.append(f"{where}: record_id {record_id!r} has the wrong prefix for {name}")
            if record_id in seen:
                errors.append(f"{where}: duplicate record_id {record_id!r} (first seen on line {seen[record_id]})")
            else:
                seen[record_id] = number
        phase = record.get("phase")
        if isinstance(phase, str) and phase not in PHASES:
            errors.append(f"{where}: unknown phase {phase!r}")
        for field in ("timestamp", "recorded_at"):
            value = record.get(field)
            if isinstance(value, str) and not _check_timestamp(value):
                errors.append(f"{where}: {field} {value!r} needs an explicit UTC offset")
        summary = record.get("summary")
        if isinstance(summary, str) and not 1 <= len(summary) <= 400:
            errors.append(f"{where}: summary must be 1-400 characters")
        source = record.get("source_url")
        if isinstance(source, str) and not source.strip():
            errors.append(f"{where}: source_url is empty; use {NOT_AVAILABLE!r} instead")
        for field, allowed in ENUMS.items():
            if field in record and record[field] not in allowed:
                errors.append(f"{where}: {field} {record[field]!r} is not one of {sorted(allowed)}")
        if "resolved" in record and not isinstance(record["resolved"], bool):
            errors.append(f"{where}: resolved must be true or false")

    for number, record in records:
        supersedes = record.get("supersedes")
        if isinstance(supersedes, str) and supersedes not in seen:
            errors.append(f"{name} line {number}: supersedes names {supersedes!r}, which is not in this file")
    return errors, len(records)


def validate_directory(directory: str | Path) -> dict[str, Any]:
    target = Path(directory)
    errors: list[str] = []
    counts: dict[str, int] = {}
    for name in FILES:
        file_errors, count = validate_file(target / name)
        errors.extend(file_errors)
        counts[name] = count
    return {"valid": not errors, "errors": errors, "counts": counts,
            "checked_files": list(FILES), "directory": str(target)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="validate-history",
                                     description="Validate the JSONL history records.")
    parser.add_argument("directory", nargs="?", default="docs/history")
    args = parser.parse_args(argv)
    result = validate_directory(args.directory)
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["valid"]:
        print(f"{len(result['errors'])} problem(s) found", file=sys.stderr)
        return 1
    print(f"all records valid: {result['counts']}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
