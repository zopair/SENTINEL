"""B-03: a sensor version must be documented, and an undocumented one is a stated gap.

Written first (TDD). On the code as it stood, `_sensor_version()` returned the string
`"unknown"` whenever the package metadata was not importable, which is what happened in the CI
jobs that produced three of the four published bundles; the recorder accepted it as a value, and
nothing downstream distinguished it from a real version.

These tests pin four things: one declared version, a version that never falls back to a value that
looks like data, a recorder that refuses an undocumented version in a new bundle, and a resolution
record for the bundles already published, so "unknown" is answered from a verifiable source
instead of a guess.
"""
from __future__ import annotations

import json
import pathlib
import re

import pytest

import sentinel
from sentinel.containment import harness
from sentinel.containment.gen2 import new_recorder
from sentinel.containment.schema import SchemaError
from verifier_v2 import verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
RESOLUTION = ROOT / "specs" / "sensor_version_resolution.json"
OBSERVED = ROOT / "artifacts" / "gen2-observations"


def _normalise(value: str) -> str:
    """PEP 440-ish comparison form: 1.0.0-rc.1 and 1.0.0rc1 are the same release."""
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _published() -> list[pathlib.Path]:
    return sorted(path for path in OBSERVED.iterdir() if (path / "events.jsonl").is_file())


def _recorded_versions(directory: pathlib.Path) -> set[str]:
    versions = set()
    for line in (directory / "events.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        version = (json.loads(line).get("details") or {}).get("sensor_version")
        if version is not None:
            versions.add(str(version))
    return versions


def _verify(directory: pathlib.Path) -> dict:
    provenance = json.loads((directory / "provenance.json").read_text())
    anchors = provenance.get("trust_anchors") or {}
    supervisor = bytes.fromhex(anchors["supervisor"])
    policy = bytes.fromhex(anchors["policy"]) if anchors.get("policy") else None
    return verify_bundle(directory, supervisor_public_key=supervisor,
                         activation_public_key=supervisor, policy_public_key=policy)


def test_the_package_declares_one_version():
    """Catches two version strings drifting apart in one repository."""
    pyproject = (ROOT / "pyproject.toml").read_text()
    declared = re.search(r'^version\s*=\s*"([^"]+)"\s*$', pyproject, re.MULTILINE)
    assert declared, "pyproject.toml has no version field"
    assert _normalise(sentinel.__version__) == _normalise(declared.group(1)), (
        sentinel.__version__, declared.group(1))


def test_the_sensor_version_never_falls_back_to_a_placeholder(monkeypatch):
    """Catches the defect B-03 records: a version that is really 'I could not tell'."""
    import importlib.metadata

    def unavailable(name):  # noqa: ARG001
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", unavailable)
    version = harness._sensor_version()
    assert version not in ("", "unknown", None), version
    assert _normalise(version) == _normalise(sentinel.__version__), version


def test_an_observation_carries_the_declared_version():
    observation = harness._observation(sensor_id="test", source="supervisor", fidelity="direct",
                                       scope="a test scope", gaps=[])
    assert _normalise(observation["sensor_version"]) == _normalise(sentinel.__version__)


@pytest.mark.parametrize("value", ["unknown", "", None])
def test_the_recorder_refuses_an_undocumented_sensor_version(value):
    """Catches a new bundle published with a version that cannot identify the code."""
    bundle = new_recorder("run-version-guard", schema_version="2.1")
    observation = {"sensor_id": "broker-request-log", "sensor_version": value,
                   "observation_source": "broker", "observation_fidelity": "mediated",
                   "coverage_scope": "synthetic:dataset", "coverage_gaps": []}
    with pytest.raises(SchemaError):
        bundle["recorder"].record("supervisor", "read_effect", observation=observation,
                                  action="read", resource="synthetic:dataset:finance-demo",
                                  allowed=True, reason="granted_by_baseline")


def test_every_published_bundle_has_a_resolution_record():
    """Catches a bundle whose version question nobody answered."""
    resolution = json.loads(RESOLUTION.read_text())["bundles"]
    published = {path.name for path in _published()}
    assert published, "no published bundles were found"
    assert published == set(resolution), (sorted(published), sorted(resolution))


def test_each_resolution_matches_the_bundle_and_names_its_source():
    resolution = json.loads(RESOLUTION.read_text())["bundles"]
    problems = []
    for path in _published():
        entry = resolution[path.name]
        recorded = _recorded_versions(path)
        if set(entry["recorded_versions"]) != recorded:
            problems.append(f"{path.name}: recorded {entry['recorded_versions']} != {recorded}")
        if entry["resolution"] not in ("recorded", "derived"):
            problems.append(f"{path.name}: resolution {entry['resolution']!r}")
        source = entry.get("source") or {}
        if entry["resolution"] == "derived":
            commit = str(source.get("commit", ""))
            if not re.fullmatch(r"[0-9a-f]{40}", commit):
                problems.append(f"{path.name}: derived from a source with no commit: {commit!r}")
            if _normalise(source.get("declared", "")) != _normalise(entry["version"]):
                problems.append(f"{path.name}: declared {source.get('declared')!r} does not "
                                f"match the resolved {entry['version']!r}")
        else:
            if "unknown" in recorded:
                problems.append(f"{path.name}: 'unknown' recorded but resolution is 'recorded'")
        if _normalise(entry["version"]) != _normalise(sentinel.__version__):
            problems.append(f"{path.name}: {entry['version']!r} is not this package's version")
    assert not problems, problems


def test_an_undocumented_version_is_reported_as_a_gap_not_a_value():
    """Catches a verifier that passes 'unknown' through as if it identified the code."""
    gaps = {}
    for path in _published():
        report = _verify(path)
        gaps[path.name] = report.get("sensor_version_gaps")
    undocumented = [name for name, value in gaps.items() if value]
    assert set(undocumented) == {
        "agent-process-containment-docker",
        "agent-process-containment-docker-userns-remap",
        "agent-process-containment-podman",
    }, gaps
    for name in undocumented:
        assert all("unknown" in str(gap) for gap in gaps[name]), gaps[name]
    assert not gaps["agent-process-containment-bubblewrap"], gaps["agent-process-containment-bubblewrap"]


def test_the_gap_does_not_change_a_published_verdict():
    """Catches a version gap silently re-grading evidence that was published before it."""
    resolution = json.loads(RESOLUTION.read_text())["bundles"]
    for path in _published():
        report = _verify(path)
        expected = resolution[path.name]
        # The three states are pinned as they stood at ab42f80, before this change.
        assert report["verdict"] == expected["verdict_v2"], (
            path.name, report["verdict"], expected["verdict_v2"])
        assert report["integrity"] == expected["integrity_v2"], (
            path.name, report["integrity"], expected["integrity_v2"])
        assert report["completeness"] == expected["completeness_v2"], (
            path.name, report["completeness"], expected["completeness_v2"])
        assert report["claim_sufficiency"] == expected["claim_sufficiency_v2"], (
            path.name, report["claim_sufficiency"], expected["claim_sufficiency_v2"])
        # B-04 separated the fields by the owner's decision: integrity is the bytes, and it was
        # not_proven before that only because the claim finding was written into it.
        assert expected["states_before_b04"]["integrity_v2"] == "not_proven"
