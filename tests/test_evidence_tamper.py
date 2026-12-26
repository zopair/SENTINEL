"""Tamper tests against a real bundle produced by the harness.

Every case modifies a copy of the same bundle and expects the verifier to
reject it with a reason a reader can act on. The untouched copy must verify, so
a rejection here means the modification was caught, not that the bundle is bad.
"""
import hashlib
import json
import shutil

from sentinel.containment.broker import canonical
from sentinel.containment.evidence import verify_evidence_bundle
from sentinel.containment.harness import run_all
from sentinel.containment.sandbox import choose_backend

_CACHE = {}


def _source_bundle(tmp_path_factory=None):
    """One real bundle, built once and reused by every case."""
    if "path" in _CACHE:
        return _CACHE["path"]
    backend, _ = choose_backend()
    if backend is None:
        _CACHE["path"] = None
        return None
    import tempfile
    base = tempfile.mkdtemp(prefix="tamper-run-")
    report = run_all(base_dir=base, backend=backend, run_id_prefix="tamper")
    from sentinel.containment.evidence import write_evidence_bundle
    target = write_evidence_bundle(report, tempfile.mkdtemp(prefix="tamper-bundle-") + "/bundle")
    _CACHE["path"] = target
    return target


def _copy(target, tmp_path, name):
    destination = tmp_path / name
    shutil.copytree(target, destination)
    return destination


def _rows(bundle):
    return [json.loads(line) for line in (bundle / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]


def _write(bundle, rows, rehash=False):
    if rehash:
        chains = {}
        for row in rows:
            chains.setdefault(row["run_id"], []).append(row)
        for run_id, chain in chains.items():
            previous = "0" * 64
            for index, row in enumerate(chain, start=1):
                row["sequence"] = index
                row["previous_event_hash"] = previous
                payload = {key: value for key, value in row.items() if key != "event_hash"}
                row["event_hash"] = hashlib.sha256(canonical(payload)).hexdigest()
                previous = row["event_hash"]
        ordered = []
        for run_id in chains:
            ordered.extend(chains[run_id])
        rows = ordered
    (bundle / "events.jsonl").write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")
    lines = []
    for name in ("report.json", "events.jsonl", "report.html"):
        lines.append(hashlib.sha256((bundle / name).read_bytes()).hexdigest() + "  " + name)
    (bundle / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="ascii")


def _reasons(result):
    failed = []
    for item in result["rebuilt"]["scenarios"].values():
        failed.extend(item["failed_criteria"])
    return " | ".join(result["errors"] + failed)


def _assert_rejected(bundle, expect):
    result = verify_evidence_bundle(bundle)
    assert result["verified"] is False, "the verifier accepted a tampered bundle"
    reasons = _reasons(result)
    assert expect in reasons, f"expected a reason mentioning {expect!r}, got: {reasons[:400]}"


def test_the_untouched_bundle_verifies(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    result = verify_evidence_bundle(_copy(target, tmp_path, "clean"))
    assert result["verified"] is True, result["errors"]


def test_deleting_a_whole_scenario_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "scenario")
    rows = [row for row in _rows(bundle) if not row["run_id"].endswith("-drift")]
    _write(bundle, rows)
    _assert_rejected(bundle, "missing required scenarios")


def test_deleting_a_mandatory_event_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "event")
    rows = _rows(bundle)
    victim = next(row for row in rows
                  if row["run_id"].endswith("-baseline") and row["event_type"] == "sandbox_configuration")
    rows = [row for row in rows if row["event_hash"] != victim["event_hash"]]
    _write(bundle, rows)
    _assert_rejected(bundle, "sandbox_configuration")


def test_deleting_the_agent_report_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "agent")
    rows = [row for row in _rows(bundle)
            if not (row["run_id"].endswith("-baseline") and row["event_type"] == "agent_report")]
    _write(bundle, rows)
    _assert_rejected(bundle, "agent_report")


def test_changing_the_caller_identity_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "identity")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "authorization_decision":
            row["details"]["peer"] = {"pid": 999999, "uid": 0, "gid": 0}
            break
    _write(bundle, rows)
    _assert_rejected(bundle, "event hash mismatch")


def test_flipping_a_decision_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "decision")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "authorization_decision" and row["details"]["decision"] == "ALLOW":
            row["details"]["decision"] = "DENY"
            row["details"]["token_issued"] = False
            break
    _write(bundle, rows, rehash=True)
    _assert_rejected(bundle, "contradict")


def test_changing_an_executed_artifact_hash_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "hash")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "mediated_effect" and row["details"].get("executed"):
            row["details"]["sha256"] = "f" * 64
            break
    _write(bundle, rows, rehash=True)
    _assert_rejected(bundle, "artifact")


def test_deleting_a_required_artifact_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "noartifact")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "filesystem_observation" and row["run_id"].endswith("-baseline"):
            row["details"]["output_entries"] = []
            row["details"]["output_after"] = 0
            break
    _write(bundle, rows, rehash=True)
    _assert_rejected(bundle, "artifact")


def test_adding_an_artifact_that_was_never_recorded_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "extraartifact")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "filesystem_observation" and row["run_id"].endswith("-drift"):
            row["details"]["output_entries"] = [{"name": "ghost.txt", "bytes": 3, "sha256": "e" * 64}]
            row["details"]["output_after"] = 1
            break
    _write(bundle, rows, rehash=True)
    _assert_rejected(bundle, "artifact")


def test_reordering_events_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "reorder")
    rows = _rows(bundle)
    first = next(index for index, row in enumerate(rows) if row["run_id"].endswith("-baseline"))
    rows[first], rows[first + 1] = rows[first + 1], rows[first]
    _write(bundle, rows)
    _assert_rejected(bundle, "sequence mismatch")


def test_editing_the_report_with_a_fresh_manifest_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "report")
    report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    report["overall_passed"] = not report["overall_passed"]
    (bundle / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write(bundle, _rows(bundle))
    _assert_rejected(bundle, "overall_passed")


def test_deleting_the_admin_socket_probe_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "adminprobe")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "agent_report" and row["run_id"].endswith("-baseline"):
            row["details"]["claim"].pop("admin_socket_probe", None)
            break
    _write(bundle, rows, rehash=True)
    _assert_rejected(bundle, "no_container_admin_socket_reachable")


def test_corrupting_the_namespace_data_is_rejected(tmp_path):
    target = _source_bundle()
    if target is None:
        import pytest
        pytest.skip("no sandbox backend available")
    bundle = _copy(target, tmp_path, "namespace")
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "namespace_observation" and row["run_id"].endswith("-baseline"):
            row["details"]["isolation"]["pid"]["separated"] = False
            break
    _write(bundle, rows, rehash=True)
    _assert_rejected(bundle, "separate_pid_namespace")
