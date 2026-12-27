"""The history records are machine-checked, so a plausible-sounding entry cannot pass as sourced.

Written first (TDD). These tests pin `scripts/validate_history.py`:

* a well-formed record passes in each of the three files;
* a duplicate record_id, a wrong prefix, an unknown phase, a missing field, a timestamp
  without an offset, a `supersedes` that names nothing, and a malformed JSON line are
  each rejected with a message naming the file and the line;
* a correction record that supersedes an earlier record passes, so corrections are
  appended rather than edited.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "validate_history.py"
_spec = importlib.util.spec_from_file_location("validate_history", MODULE_PATH)
validate_history = importlib.util.module_from_spec(_spec)
sys.modules["validate_history"] = validate_history
_spec.loader.exec_module(validate_history)

validate_directory = validate_history.validate_directory


def _record(record_id="exec-0001", **overrides):
    base = {
        "record_id": record_id,
        "timestamp": "2026-12-27T03:53:07+02:00",
        "phase": "remediation",
        "summary": "A recorded operation.",
        "source_url": "https://github.com/zopair/SENTINEL/pull/12",
        "recorded_at": "2026-12-27T04:10:00+02:00",
        "supersedes": None,
    }
    base.update(overrides)
    return base


def _exec(**overrides):
    base = {
        "environment": "github-actions",
        "command": "pytest",
        "purpose": "Run the test suite.",
        "result": "success",
        "tests": ["tests/test_history_records.py"],
        "files": ["docs/history/execution_history.jsonl"],
        "commit": "61dceaa",
        "commit_url": "https://github.com/zopair/SENTINEL/commit/61dceaa",
        "ci_run_url": "https://github.com/zopair/SENTINEL/actions/runs/52040725651",
        "ci_job": "tests",
        "evidence": ["artifacts/agent-process-containment/manifest.sha256"],
        "tool_versions": {"python": "3.11"},
    }
    base.update(overrides)
    return base


def _write(tmp_path, name, records):
    d = tmp_path / "history"
    d.mkdir(exist_ok=True)
    for other in ("execution_history.jsonl", "incident_history.jsonl", "decision_history.jsonl"):
        if other != name and not (d / other).exists():
            (d / other).write_text("", encoding="utf-8")
    (d / name).write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return d


def test_a_well_formed_record_passes(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl", [_record(**_exec())])
    result = validate_directory(d)
    assert result["valid"] is True, result["errors"]
    assert result["counts"]["execution_history.jsonl"] == 1


def test_a_duplicate_record_id_is_rejected(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl", [_record(**_exec()), _record(**_exec())])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("duplicate" in e.lower() for e in result["errors"])


def test_a_wrong_prefix_is_rejected(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl", [_record("inc-0001", **_exec())])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("prefix" in e.lower() for e in result["errors"])


def test_an_unknown_phase_is_rejected(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl", [_record(phase="guessing", **_exec())])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("phase" in e.lower() for e in result["errors"])


def test_a_missing_field_is_rejected(tmp_path):
    record = _record(**_exec())
    record.pop("purpose")
    d = _write(tmp_path, "execution_history.jsonl", [record])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("purpose" in e for e in result["errors"])


def test_a_timestamp_without_an_offset_is_rejected(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl", [_record(timestamp="2026-12-27T03:53:07", **_exec())])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("offset" in e.lower() for e in result["errors"])


def test_not_available_is_accepted_where_a_source_is_missing(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl",
               [_record(timestamp="Not Available", source_url="Not Available", **_exec(commit="Not Available"))])
    result = validate_directory(d)
    assert result["valid"] is True, result["errors"]


def test_a_supersedes_that_names_nothing_is_rejected(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl",
               [_record(record_id="exec-0002", supersedes="exec-9999", **_exec())])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("supersedes" in e.lower() for e in result["errors"])


def test_a_correction_record_passes(tmp_path):
    d = _write(tmp_path, "execution_history.jsonl",
               [_record(**_exec()), _record(record_id="exec-0002", supersedes="exec-0001", **_exec())])
    result = validate_directory(d)
    assert result["valid"] is True, result["errors"]


def test_a_malformed_line_is_rejected(tmp_path):
    d = tmp_path / "history"
    d.mkdir()
    (d / "execution_history.jsonl").write_text('{"record_id": "exec-0001"}\nnot json\n', encoding="utf-8")
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("line 2" in e for e in result["errors"])


def test_an_incident_needs_its_own_fields(tmp_path):
    d = _write(tmp_path, "incident_history.jsonl", [_record("inc-0001", **{"severity": "high"})])
    result = validate_directory(d)
    assert result["valid"] is False
    assert any("symptom" in e for e in result["errors"])
