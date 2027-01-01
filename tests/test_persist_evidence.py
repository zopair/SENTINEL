"""CI-produced evidence bundles are copied into the repository, not left in expiring artifacts.

Written first (TDD). These tests pin ``scripts/persist_evidence.persist``:

* the three bundle files and their manifest land in the target directory with the
  same bytes, and a provenance record names the run, the head commit and each
  file's SHA-256;
* a bundle whose file does not match its own manifest is refused;
* a bundle missing a mandatory file is refused;
* a run that is not on the branch the evidence belongs to is refused, so a pull
  request from a fork or a scratch branch can never write to the release branch.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import sys

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "persist_evidence.py"
_spec = importlib.util.spec_from_file_location("persist_evidence", MODULE_PATH)
persist_evidence = importlib.util.module_from_spec(_spec)
sys.modules["persist_evidence"] = persist_evidence
_spec.loader.exec_module(persist_evidence)

persist = persist_evidence.persist
RefusedError_ = persist_evidence.EvidencePersistenceRefused

BRANCH = "release/poc-v1.0.0"


def _bundle(tmp_path: pathlib.Path, *, tamper: bool = False, drop: str | None = None) -> pathlib.Path:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    files = {"report.json": '{"overall_passed": false}\n',
             "events.jsonl": '{"sequence": 1}\n',
             "report.html": "<html></html>\n"}
    lines = []
    for name, content in files.items():
        if name == drop:
            continue
        data = content.encode("utf-8")
        (bundle / name).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
    if tamper:
        (bundle / "report.json").write_bytes(b'{"overall_passed": true}\n')
    (bundle / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="ascii")
    return bundle


def _persist(bundle, target, **overrides):
    kwargs = dict(branch=BRANCH, expected_branch=BRANCH, run_id="52035853693",
                  head_sha="05369fcc" + "0" * 32, backend="docker", target=target)
    kwargs.update(overrides)
    return persist(bundle, **kwargs)


def test_the_bundle_and_its_provenance_are_copied(tmp_path):
    bundle = _bundle(tmp_path)
    root = tmp_path / "repo" / "artifacts" / "agent-process-containment-docker"
    record = _persist(bundle, root)
    # One CI run, one directory: the run id names it, so two runs of the same job
    # are two records rather than one record written twice.
    target = root / "52035853693"
    assert record["target"] == str(target)

    assert (target / "report.json").read_bytes() == (bundle / "report.json").read_bytes()
    assert (target / "events.jsonl").read_bytes() == (bundle / "events.jsonl").read_bytes()
    assert (target / "manifest.sha256").read_text(encoding="ascii") == \
        (bundle / "manifest.sha256").read_text(encoding="ascii")
    provenance = json.loads((target / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["run_id"] == "52035853693"
    assert provenance["head_sha"] == "05369fcc" + "0" * 32
    assert provenance["backend"] == "docker"
    assert provenance["branch"] == BRANCH
    for name in ("report.json", "events.jsonl", "report.html"):
        digest = hashlib.sha256((bundle / name).read_bytes()).hexdigest()
        assert provenance["sha256"][name] == digest
        assert record["sha256"][name] == digest
    assert record["files"] == ["events.jsonl", "manifest.json", "manifest.sha256",
                               "provenance.json", "report.html", "report.json"]
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["run_id"] == "52035853693"
    assert manifest["files"]["provenance.json"] == \
        hashlib.sha256((target / "provenance.json").read_bytes()).hexdigest()


def test_a_tampered_file_is_refused(tmp_path):
    bundle = _bundle(tmp_path, tamper=True)
    try:
        _persist(bundle, tmp_path / "out")
    except RefusedError_ as exc:
        assert "report.json" in str(exc)
        return
    raise AssertionError("a bundle that fails its own manifest must be refused")


def test_a_missing_mandatory_file_is_refused(tmp_path):
    bundle = _bundle(tmp_path, drop="events.jsonl")
    try:
        _persist(bundle, tmp_path / "out")
    except RefusedError_ as exc:
        assert "events.jsonl" in str(exc)
        return
    raise AssertionError("a bundle without events.jsonl must be refused")


def test_a_run_from_another_branch_is_refused(tmp_path):
    bundle = _bundle(tmp_path)
    try:
        _persist(bundle, tmp_path / "out", branch="feature/scratch")
    except RefusedError_ as exc:
        assert "branch" in str(exc)
        return
    raise AssertionError("only the release branch may persist evidence")


def test_a_second_run_is_a_second_directory_and_the_first_is_untouched(tmp_path):
    bundle = _bundle(tmp_path)
    root = tmp_path / "out"
    first = _persist(bundle, root)
    before = {name: hashlib.sha256((pathlib.Path(first["target"]) / name).read_bytes()).hexdigest()
              for name in first["files"]}

    second = _persist(bundle, root, run_id="52035853694")

    assert second["target"] != first["target"]
    after = {name: hashlib.sha256((pathlib.Path(first["target"]) / name).read_bytes()).hexdigest()
             for name in first["files"]}
    assert after == before, "persisting a second run modified the first run's evidence"
    assert sorted(p.name for p in root.iterdir()) == ["52035853693", "52035853694"]


def test_persisting_the_same_run_twice_is_refused(tmp_path):
    """The same run id means the same run: a repeat would replace a recorded bundle."""
    bundle = _bundle(tmp_path)
    root = tmp_path / "out"
    _persist(bundle, root)
    try:
        _persist(bundle, root)
    except RefusedError_ as exc:
        assert "already holds a recorded run" in str(exc)
        return
    raise AssertionError("a second write into the same run directory must be refused")
