"""A4: a real run, signed as it happens, producing a verifiable bundle.

This runs the actual harness on the available backend. It is not a synthetic
bundle: the recorder is wired into the run before it starts, and every event in
the bundle is one the run produced.
"""
from __future__ import annotations

import pathlib

from sentinel.containment.gen2 import finish, new_recorder
from sentinel.containment.harness import run_scenario
from sentinel.containment.keys import KeyRing, key_id_for
from sentinel.containment.sandbox import choose_backend
from sentinel.containment.verifier import verify_bundle


def _verify(bundle, directory):
    ring = KeyRing()
    ring.add(key_id_for(bundle["supervisor_public"]), bundle["supervisor_public"],
             source="supervisor")
    return verify_bundle(directory, keyring=ring,
                         supervisor_public_key=bundle["supervisor_public"],
                         activation_public_key=bundle["supervisor_public"],
                         policy_public_key=bundle["policy_public"])


def test_a_real_run_produces_a_verifiable_generation_two_bundle(tmp_path):
    backend, _notes = choose_backend()
    bundle = new_recorder("run-gen2-baseline")
    run_scenario("baseline", backend, base_dir=str(tmp_path / "run"),
                 run_id="run-gen2-baseline", mirror=bundle["recorder"])
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    report = _verify(bundle, directory)
    assert report["integrity"] == "proven", report
    assert report["completeness"] == "proven", report
    assert report["verdict"] == "proven", report
    assert report["events"] > 10


def test_a_deleted_event_is_caught_in_the_generation_two_bundle(tmp_path):
    backend, _notes = choose_backend()
    bundle = new_recorder("run-gen2-tamper")
    run_scenario("baseline", backend, base_dir=str(tmp_path / "run"),
                 run_id="run-gen2-tamper", mirror=bundle["recorder"])
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    events_path = directory / "events.jsonl"
    lines = [line for line in events_path.read_text().splitlines() if line.strip()]
    events_path.write_text("\n".join(lines[:-2]) + "\n")
    report = _verify(bundle, directory)
    assert report["verdict"] != "proven", report


def test_the_verification_script_reports_proven_for_a_real_bundle(tmp_path):
    import subprocess
    import sys

    backend, _notes = choose_backend()
    bundle = new_recorder("run-gen2-script")
    run_scenario("baseline", backend, base_dir=str(tmp_path / "run"),
                 run_id="run-gen2-script", mirror=bundle["recorder"])
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    root = pathlib.Path(__file__).resolve().parents[1]
    completed = subprocess.run(
        [sys.executable, str(root / "scripts" / "verify_gen2_bundle.py"),
         "--bundle-dir", str(directory), "--allow-unanchored"],
        capture_output=True, text=True, env={"PYTHONPATH": str(root), "PATH": "/usr/bin:/bin"})
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert '"verdict": "proven"' in completed.stdout
