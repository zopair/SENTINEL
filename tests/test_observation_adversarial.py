"""Phase C: attempts to forge, hide or launder an observation.

Every case starts from the real 2.1 bundle a bubblewrap run produced and changes it the way
an attacker would: append a read that never happened, delete a read that did, relabel an
agent's own account as a direct observation, widen a coverage scope after signing, or hide a
secret value somewhere in the bundle. Each one has to be caught by both verifiers.
"""
from __future__ import annotations

import json
import pathlib
import shutil

from sentinel.containment.keys import KeyRing, key_id_for
from sentinel.containment.verifier import verify_bundle as verify_v1
from verifier_v2 import scan_for_secret
from verifier_v2 import verify_bundle as verify_v2

ROOT = pathlib.Path(__file__).resolve().parents[1]
REAL = ROOT / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"


def _copy(tmp_path: pathlib.Path) -> pathlib.Path:
    target = tmp_path / "bundle"
    shutil.copytree(REAL, target)
    return target


def _rows(bundle: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines()
            if line.strip()]


def _write(bundle: pathlib.Path, rows: list[dict]) -> None:
    (bundle / "events.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    import hashlib
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["files"] = {name: hashlib.sha256((bundle / name).read_bytes()).hexdigest()
                         for name in manifest.get("files", {}) if (bundle / name).is_file()}
    (bundle / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")


def _verdicts(bundle: pathlib.Path) -> tuple[str, str]:
    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    supervisor = bytes.fromhex(trust["supervisor"])
    policy = bytes.fromhex(trust["policy"])
    ring = KeyRing()
    ring.add(key_id_for(supervisor), supervisor, source="supervisor")
    first = verify_v1(bundle, keyring=ring, supervisor_public_key=supervisor,
                      activation_public_key=supervisor, policy_public_key=policy)
    second = verify_v2(bundle, supervisor_public_key=supervisor,
                       activation_public_key=supervisor, policy_public_key=policy)
    return first["verdict"], second["verdict"]


def test_the_real_bundle_earns_the_recorded_verdict_before_anything_is_changed(tmp_path):
    """B-01: the second verifier no longer credits the unobserved read; the first keeps its
    historical answer. See docs/audit/VERDICT_CHANGE_B01.md."""
    assert _verdicts(_copy(tmp_path)) == ("proven", "not_proven")


def test_an_appended_read_that_never_happened_is_rejected(tmp_path):
    bundle = _copy(tmp_path)
    rows = _rows(bundle)
    forged = next(row for row in rows if row["event_type"] == "read_effect")
    rows.append({**forged, "sequence": forged["sequence"] + 1000,
                 "details": {**forged["details"], "resource": "synthetic:dataset:payroll"}})
    _write(bundle, rows)
    first, second = _verdicts(bundle)
    assert first != "proven" and second != "proven", (first, second)


def test_a_deleted_read_is_rejected(tmp_path):
    bundle = _copy(tmp_path)
    rows = _rows(bundle)
    index = next(i for i, row in enumerate(rows) if row["event_type"] == "read_effect")
    _write(bundle, rows[:index] + rows[index + 1:])
    first, second = _verdicts(bundle)
    assert first != "proven" and second != "proven", (first, second)


def test_relabelling_an_observation_as_direct_is_rejected(tmp_path):
    bundle = _copy(tmp_path)
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "read_effect":
            row["details"]["observation_fidelity"] = "direct"
            break
    _write(bundle, rows)
    first, second = _verdicts(bundle)
    assert first != "proven" and second != "proven", (first, second)


def test_widening_a_coverage_scope_after_signing_is_rejected(tmp_path):
    bundle = _copy(tmp_path)
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "read_effect":
            row["details"]["coverage_scope"] = "synthetic:"
            break
    _write(bundle, rows)
    first, second = _verdicts(bundle)
    assert first != "proven" and second != "proven", (first, second)


def test_a_secret_value_hidden_in_the_real_bundle_is_found(tmp_path):
    bundle = _copy(tmp_path)
    secret = "token-9f2c1b7a-that-should-never-appear"
    rows = _rows(bundle)
    for row in rows:
        if row["event_type"] == "agent_report":
            row["details"]["claim"] = {**row["details"].get("claim", {}), "note": secret}
            break
    _write(bundle, rows)
    found = scan_for_secret(bundle, secret)
    assert found["found"] is True, found
    assert any("events.jsonl" in location for location in found["locations"]), found
    assert scan_for_secret(bundle, "no-such-value-anywhere")["found"] is False
