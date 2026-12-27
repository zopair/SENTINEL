"""Phase B: the differential and mutation harness must pass, not just run.

This is the gate the roadmap asks for: the two verifiers agree on the reference
bundles, both refuse every tampered bundle, and every fault injected into the
first verifier is caught by the second.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_the_two_verifiers_agree_and_the_second_catches_every_mutation():
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "differential.py"), "--json"],
        capture_output=True, text=True, cwd=str(ROOT),
        env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin"})
    assert completed.stdout, completed.stderr
    report = json.loads(completed.stdout)
    assert completed.returncode == 0, {
        "divergences": report["divergences"],
        "missed_mutations": report["missed_mutations"],
        "accepted_tampered": report["accepted_tampered"],
    }
    assert report["ok"] is True
    reference = [row for row in report["differential"] if row["bundle"].startswith("reference:")]
    assert len(reference) == 4
    assert all(row["v1"] == row["v2"] == "proven" for row in reference), reference
    assert len(report["mutations"]) == 7
    assert all(entry["disagreed"] for entry in report["mutations"]), report["mutations"]

    observation = [row for row in report["differential"]
                   if row["bundle"].startswith("observation:")]
    assert len(observation) == 5, observation
    proven = [row for row in observation if row["bundle"] == "observation:covered-read"]
    assert proven and proven[0]["v1"] == proven[0]["v2"] == "proven", proven
    refused = [row for row in observation if row["bundle"] != "observation:covered-read"]
    assert all(row["v1"] != "proven" and row["v2"] != "proven" for row in refused), refused
