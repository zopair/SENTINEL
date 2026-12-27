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
    names = {row["bundle"] for row in observation}
    negative = {"observation:agent-reported", "observation:outside-scope",
                "observation:in-a-gap", "observation:no-coverage-scope"}
    assert negative <= names, names
    assert "observation:agent-process-containment-bubblewrap" in names, names
    refused = [row for row in observation if row["bundle"] in negative]
    assert all(row["v1"] != "proven" and row["v2"] != "proven" for row in refused), refused
    proven = [row for row in observation if row["bundle"] not in negative]
    # B-01: the first verifier keeps the historical answer everywhere. The second credits a
    # read only where the bundle records its execution, so the synthetic covered-read fixture
    # stays proven and the four published bundles, which record no execution, do not. See
    # docs/audit/VERDICT_CHANGE_B01.md.
    assert all(row["v1"] == "proven" for row in proven), proven
    with_execution = {"observation:covered-read"}
    assert all(row["v2"] == ("proven" if row["bundle"] in with_execution else "not_proven")
               for row in proven), proven
