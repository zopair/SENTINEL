"""B-04: what the evidence proves about source independence, and what it must not claim.

Written first (TDD). Three groups:

* the verifier's fields are separated: `integrity` is the bytes, `claim_sufficiency` is whether
  the observations support the claim, `completeness` is whether the expected sources are present,
  and `verdict` is not_proven while the claim is unsupported even though the bytes are intact;
* source independence is computed from the bundle and never inferred: logical keys, a shared pid
  or an absent process proof are all `not_proven`, and the claim says so;
* the B-03 version resolution is checked against git, not against the JSON file that asserts it.
"""
from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from verifier_v2 import verify_bundle
from verifier_v2.claims import build_claims
from verifier_v2.verify import source_independence

ROOT = pathlib.Path(__file__).resolve().parents[1]
OBSERVED = ROOT / "artifacts" / "gen2-observations"
RESOLUTION = ROOT / "specs" / "sensor_version_resolution.json"


def _verify(directory: pathlib.Path) -> dict:
    provenance = json.loads((directory / "provenance.json").read_text())
    anchors = provenance.get("trust_anchors") or {}
    supervisor = bytes.fromhex(anchors["supervisor"])
    policy = bytes.fromhex(anchors["policy"]) if anchors.get("policy") else None
    return verify_bundle(directory, supervisor_public_key=supervisor,
                         activation_public_key=supervisor, policy_public_key=policy)


def _published() -> list[pathlib.Path]:
    return sorted(path for path in OBSERVED.iterdir() if (path / "events.jsonl").is_file())


# -- the four dimensions ---------------------------------------------------

def test_the_report_names_its_own_version():
    """Catches a field changing meaning under the same report shape."""
    report = _verify(_published()[0])
    assert report["report_version"] == 2


@pytest.mark.parametrize("bundle", [path.name for path in _published()])
def test_integrity_is_the_bytes_and_sufficiency_is_the_claim(bundle):
    """The four published bundles: intact bytes, insufficient evidence, verdict not_proven."""
    report = _verify(OBSERVED / bundle)
    assert report["integrity"] == "proven", report["integrity_problems"]
    assert report["claim_sufficiency"] == "not_proven", report["claim_sufficiency_problems"]
    assert report["completeness"] == "proven", report["completeness_problems"]
    assert report["verdict"] == "not_proven"


def test_the_unobserved_read_is_a_sufficiency_problem_not_corruption():
    """Catches B-01's finding being reported as if the bytes had failed."""
    report = _verify(OBSERVED / "agent-process-containment-bubblewrap")
    assert not any("no observation in this bundle records whether it executed" in problem
                   for problem in report["integrity_problems"]), report["integrity_problems"]
    assert any("no observation in this bundle records whether it executed" in problem
               for problem in report["claim_sufficiency_problems"])


# -- independence ----------------------------------------------------------

def test_the_published_bundles_do_not_prove_source_independence():
    report = _verify(OBSERVED / "agent-process-containment-bubblewrap")
    independence = report["source_independence"]
    assert independence["state"] == "not_proven"
    assert independence["sources"], independence
    assert any("supervisor" in reason for reason in independence["reasons"]), independence


def test_the_claim_about_independence_is_not_proven():
    directory = OBSERVED / "agent-process-containment-bubblewrap"
    claims = build_claims(directory, _verify(directory))
    independence = [claim for claim in claims if claim["id"] == "source-independence"]
    assert independence, [claim["id"] for claim in claims]
    assert independence[0]["state"] == "not_proven"
    assert "not proven" in independence[0]["statement"].lower()


def _registration(source: str, pid: int, *, key: str = "k") -> dict:
    return {"source": source, "pid": pid, "start_time": "2026-12-27T00:00:00Z",
            "exe_sha256": "a" * 64, "public_key": key * 64, "key_id": "ed25519:" + key * 16,
            "registered_by": "supervisor"}


def test_separate_logical_keys_do_not_prove_independence():
    """Negative control: distinct keys in one process are still one process."""
    result = source_independence([_registration("broker", 41, key="a"),
                                  _registration("tool_service", 41, key="b")],
                                 supervisor_pid=41)
    assert result["state"] == "not_proven"
    assert any("same process" in reason or "pid" in reason for reason in result["reasons"])


def test_a_repeated_pid_is_not_independence():
    result = source_independence([_registration("broker", 7), _registration("tool_service", 7)],
                                 supervisor_pid=99)
    assert result["state"] == "not_proven"


def test_distinct_pids_without_a_process_proof_are_not_independence():
    """Negative control: a pid is a number the supervisor writes, not an attestation."""
    result = source_independence([_registration("broker", 11), _registration("tool_service", 12)],
                                 supervisor_pid=99)
    assert result["state"] == "not_proven"
    assert any("attestation" in reason or "proof" in reason for reason in result["reasons"])


def test_no_registrations_prove_nothing():
    result = source_independence([], supervisor_pid=1)
    assert result["state"] == "not_proven"


# -- the B-03 resolution, checked against git ------------------------------

def _declared_version(commit: str, path: str = "pyproject.toml") -> str:
    """The version a commit declares, read from git; raises if it cannot be read."""
    if not (len(commit) == 40 and all(character in "0123456789abcdef" for character in commit)):
        raise ValueError(f"not a commit id: {commit!r}")
    completed = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=ROOT,
                               capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise ValueError(f"{path} cannot be read at {commit}: "
                         f"{completed.stderr.strip().splitlines()[-1] if completed.stderr else ''}")
    for line in completed.stdout.splitlines():
        if line.startswith("version"):
            return line.split("=", 1)[1].strip().strip('"')
    raise ValueError(f"{path} at {commit} declares no version")


def test_the_resolution_matches_the_commit_it_names():
    """Catches the JSON file being trusted instead of the source it cites."""
    resolution = json.loads(RESOLUTION.read_text())["bundles"]
    for name, entry in resolution.items():
        if entry["resolution"] != "derived":
            continue
        source = entry["source"]
        declared = _declared_version(source["commit"], source["file"])
        assert declared == source["declared"], (name, declared, source["declared"])


def test_a_bundle_with_no_commit_is_not_resolved_by_invention():
    resolution = json.loads(RESOLUTION.read_text())["bundles"]
    for name, entry in resolution.items():
        if entry["resolution"] == "recorded":
            assert "commit" not in (entry.get("source") or {}), name
            assert "unknown" not in entry["recorded_versions"], name


def test_the_check_fails_on_a_commit_that_does_not_exist():
    with pytest.raises(ValueError):
        _declared_version("0" * 40)


def test_the_check_fails_when_the_file_is_missing_at_the_commit():
    commit = json.loads(RESOLUTION.read_text())["bundles"][
        "agent-process-containment-docker"]["source"]["commit"]
    with pytest.raises(ValueError):
        _declared_version(commit, "not-a-real-file.toml")


def test_the_check_fails_on_a_version_that_differs():
    """The comparison is the test's, so a wrong declared value cannot pass."""
    commit = json.loads(RESOLUTION.read_text())["bundles"][
        "agent-process-containment-docker"]["source"]["commit"]
    assert _declared_version(commit) != "9.9.9"
