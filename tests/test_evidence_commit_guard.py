"""A published reference bundle must survive any later run, including a stale one.

The first commit of a generation-2 bundle for a backend is the fixed reference.
CI used to regenerate every bundle on every push and force-commit the result, so
a run that started before the bundles were restored replaced three of the four
reference bundles on the branch. These tests hold the guard that prevents it.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "commit_gen2_bundle.py"

BACKENDS = [
    "agent-process-containment",
    "agent-process-containment-podman",
    "agent-process-containment-docker",
    "agent-process-containment-docker-userns-remap",
]


def _incoming(tmp_path: pathlib.Path) -> pathlib.Path:
    source = tmp_path / "incoming"
    source.mkdir()
    (source / "events.jsonl").write_text("a newer run\n", encoding="utf-8")
    (source / "provenance.json").write_text(json.dumps({"ci_run_id": "newer"}), encoding="utf-8")
    (source / "manifest.json").write_text(
        json.dumps({"files": {"events.jsonl": "0" * 64}}), encoding="utf-8"
    )
    return source


def _commit(source: pathlib.Path, target: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable, str(SCRIPT),
            "--bundle-dir", str(source),
            "--target", str(target),
            "--run-id", "999", "--run-url", "https://example.invalid/run",
            "--head-sha", "0" * 40, "--backend", "bubblewrap",
            "--if-absent",
        ],
        capture_output=True, text=True,
    )


def test_a_published_reference_bundle_is_never_replaced(tmp_path):
    """Asserts the bytes on disk after a second run equal the bytes before it."""
    target = tmp_path / "artifacts" / "gen2" / "agent-process-containment"
    target.mkdir(parents=True)
    reference = {
        "events.jsonl": "the published reference run\n",
        "manifest.json": json.dumps({"files": {"events.jsonl": "a" * 64}}, sort_keys=True),
        "provenance.json": json.dumps({"ci_run_id": "52101687414"}, sort_keys=True),
    }
    for name, text in reference.items():
        (target / name).write_text(text, encoding="utf-8")
    before = {path.name: path.read_bytes() for path in sorted(target.iterdir())}

    result = _commit(_incoming(tmp_path), target)

    assert result.returncode == 0, result.stderr
    assert "leaving it untouched" in result.stdout, result.stdout
    after = {path.name: path.read_bytes() for path in sorted(target.iterdir())}
    assert after == before, "a later run replaced the published reference bundle"


def test_the_commit_job_asks_for_an_existing_bundle_to_be_left_alone():
    """Asserts the workflow passes --if-absent, not just that the flag exists."""
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    start = workflow.index("commit_gen2_bundle.py")
    assert "--if-absent" in workflow[start:start + 400], (
        "the evidence commit job would replace a published bundle"
    )


def test_every_backend_has_its_reference_bundle_committed():
    """The guard is a no-op for a backend whose bundle is not in the checkout."""
    for backend in BACKENDS:
        assert (ROOT / "artifacts" / "gen2" / backend / "manifest.json").is_file(), backend


def test_a_rerun_cannot_rewrite_a_published_reference_bundle(tmp_path):
    """The guard, proved against the real reference bundle and a bundle that would replace it."""
    import shutil

    reference = ROOT / "artifacts" / "gen2" / "agent-process-containment"
    target = tmp_path / "artifacts" / "gen2" / "agent-process-containment"
    target.parent.mkdir(parents=True)
    shutil.copytree(reference, target)
    before = {path.name: path.read_bytes() for path in sorted(target.iterdir())}

    incoming = tmp_path / "incoming"
    shutil.copytree(reference, incoming)
    (incoming / "events.jsonl").write_text("a newer run that would replace it\n", encoding="utf-8")

    result = _commit(incoming, target)

    assert result.returncode == 0, result.stderr
    assert "leaving it untouched" in result.stdout, result.stdout
    after = {path.name: path.read_bytes() for path in sorted(target.iterdir())}
    assert after == before, sorted(set(after) ^ set(before)) or "the bytes changed"


def test_the_script_refuses_to_replace_a_bundle_without_force(tmp_path):
    """Defence in depth: a caller that forgets the flag still cannot overwrite a reference."""
    target = tmp_path / "artifacts" / "gen2" / "agent-process-containment"
    target.mkdir(parents=True)
    (target / "events.jsonl").write_text("the published reference\n", encoding="utf-8")
    (target / "manifest.json").write_text("{}", encoding="utf-8")
    before = {path.name: path.read_bytes() for path in sorted(target.iterdir())}

    result = subprocess.run(
        [sys.executable, str(SCRIPT),
         "--bundle-dir", str(_incoming(tmp_path)), "--target", str(target),
         "--run-id", "999", "--run-url", "https://example.invalid/run",
         "--head-sha", "0" * 40, "--backend", "bubblewrap"],
        capture_output=True, text=True)

    assert result.returncode != 0, result.stdout
    assert "refus" in (result.stdout + result.stderr).lower()
    after = {path.name: path.read_bytes() for path in sorted(target.iterdir())}
    assert after == before, "the script replaced a bundle without being told to"
