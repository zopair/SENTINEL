"""A recorded run keeps its identity, its directory and its digests.

Written first (TDD). The defects these tests hold:

* a run id was a constant, so two runs of the same variant or arm claimed the
  same identity and the record could not tell them apart;
* the bundle writer used ``mkdir(exist_ok=True)`` and ``"w"``, so a second run
  replaced the first run's files and rewrote the manifest to match, which made
  the replacement invisible in the bundle itself;
* the CI persistence step copied a bundle straight into its target directory, so
  a later run of the same job replaced the earlier bundle and its provenance.

Each test states the property that has to hold for old evidence to survive.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from sentinel.evidence_integrity import (
    EvidenceWouldBeReplaced,
    claim_run_directory,
    new_run_id,
    verify_manifest,
    write_manifest,
)
from sentinel.injection_chain.experiment import run_experiment
from sentinel.injection_chain.runner import run_chain


# -- identity ---------------------------------------------------------------

def test_run_ids_are_unique_and_sortable():
    ids = [new_run_id("injection-experiment") for _ in range(2000)]
    assert len(set(ids)) == len(ids), "two runs were given the same id"
    assert all(part.startswith("injection-experiment-") for part in ids)
    assert all(part.count("-") == 3 for part in ids)
    stamps = [part.split("-")[-2] for part in ids]
    assert stamps == sorted(stamps), "the timestamp part does not move forward"


def test_a_run_id_is_usable_as_a_directory_name():
    value = new_run_id("Injection Experiment / arm 1")
    assert value.startswith("injection-experiment-arm-1-")
    assert "/" not in value and " " not in value


def test_claiming_the_same_run_twice_is_refused(tmp_path):
    first, claimed = claim_run_directory(tmp_path, run_id="injection-chain-20270101T000000Z-abcd1234")
    assert first.is_dir() and claimed == first.name
    with pytest.raises(EvidenceWouldBeReplaced):
        claim_run_directory(tmp_path, run_id=claimed)


def test_two_automatic_claims_never_share_a_directory(tmp_path):
    paths = {claim_run_directory(tmp_path, prefix="run")[0] for _ in range(50)}
    assert len(paths) == 50


# -- digests ----------------------------------------------------------------

def _bundle(tmp_path: pathlib.Path) -> pathlib.Path:
    directory = tmp_path / "bundle"
    directory.mkdir()
    (directory / "events.jsonl").write_text('{"sequence": 1}\n', encoding="utf-8")
    (directory / "report.json").write_text('{"verdict": "proven"}\n', encoding="utf-8")
    write_manifest(directory, run_id="run-1")
    return directory


def test_a_fresh_manifest_verifies(tmp_path):
    assert verify_manifest(_bundle(tmp_path)) == []


def test_an_edited_file_is_caught(tmp_path):
    directory = _bundle(tmp_path)
    (directory / "report.json").write_text('{"verdict": "NOT PROVEN"}\n', encoding="utf-8")
    problems = verify_manifest(directory)
    assert any("report.json does not match its recorded SHA-256" in item for item in problems)


def test_a_deleted_file_is_caught(tmp_path):
    directory = _bundle(tmp_path)
    (directory / "events.jsonl").unlink()
    problems = verify_manifest(directory)
    assert any("events.jsonl is listed in the manifest and missing" in item for item in problems)


def test_a_file_added_after_the_run_is_caught(tmp_path):
    directory = _bundle(tmp_path)
    (directory / "extra.json").write_text("{}\n", encoding="utf-8")
    problems = verify_manifest(directory)
    assert any("extra.json is in the bundle and not in the manifest" in item for item in problems)


def test_the_manifest_digest_covers_the_file_list(tmp_path):
    directory = _bundle(tmp_path)
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["digest"]
    manifest["files"]["ghost.json"] = "0" * 64
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    problems = verify_manifest(directory)
    assert any("digest does not cover its file list" in item for item in problems)


# -- runs -------------------------------------------------------------------

def test_the_same_run_id_will_not_write_a_second_bundle(tmp_path):
    directory = tmp_path / "document"
    run_chain("document", output_dir=directory, run_id="injection-chain-fixed-0001")
    before = (directory / "manifest.json").read_bytes()
    with pytest.raises(EvidenceWouldBeReplaced):
        run_chain("document", output_dir=directory, run_id="injection-chain-fixed-0001")
    assert (directory / "manifest.json").read_bytes() == before


def test_each_run_gets_its_own_id_without_being_asked(tmp_path):
    first = run_chain("document", output_dir=tmp_path / "a")
    second = run_chain("document", output_dir=tmp_path / "b")
    assert first.run_id != second.run_id
    assert first.run_id.startswith("injection-chain-document-")


def test_a_repeated_experiment_is_a_second_record_not_a_replacement(tmp_path):
    """The six real-model runs were three arms repeated twice; a repeat must survive."""
    first = run_experiment(adapter="transcript", output_dir=tmp_path)
    first_dir = pathlib.Path(first["run_dir"])
    first_comparison = (first_dir / "comparison.json").read_bytes()
    first_manifest = verify_manifest(first_dir)

    second = run_experiment(adapter="transcript", output_dir=tmp_path)
    second_dir = pathlib.Path(second["run_dir"])

    assert first["run_id"] != second["run_id"]
    assert first_dir != second_dir
    assert first_manifest == []
    assert (first_dir / "comparison.json").read_bytes() == first_comparison
    assert verify_manifest(first_dir) == [], "the second run changed the first run's evidence"
    assert verify_manifest(second_dir) == []

    index = [json.loads(line) for line in (tmp_path / "runs.jsonl").read_text().splitlines()]
    assert [entry["run_id"] for entry in index] == [first["run_id"], second["run_id"]]
    assert all(entry["run_dir"] for entry in index)


def test_each_arm_in_a_run_has_its_own_bundle_directory(tmp_path):
    comparison = run_experiment(adapter="transcript", output_dir=tmp_path)
    run_dir = pathlib.Path(comparison["run_dir"])
    arms = [pathlib.Path(record["bundle"]).name for record in comparison["arms"]]
    assert arms == [record["arm"] for record in comparison["arms"]]
    for record in comparison["arms"]:
        assert record["bundle"].startswith(str(run_dir))
        assert verify_manifest(pathlib.Path(record["bundle"])) == []
