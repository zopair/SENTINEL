"""Security audit: the verification script trusted the bundle's own anchors, silently.

Written first (TDD). `scripts/verify_gen2_bundle_v2.py` declared an `--allow-unanchored` flag and
then ignored it: it always read the supervisor and policy keys out of the bundle's own
`provenance.json`. A bundle that names its own key therefore verifies as `proven` — which proves
internal consistency and nothing about who wrote it. The flag said "reproducibility only" and no
line of output said which of the two had happened.

The fix makes the choice explicit: anchors come from `--supervisor-key`, or from the bundle only
when `--allow-unanchored` is passed, and the JSON result records which.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_gen2_bundle_v2.py"
BUNDLE = ROOT / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), "--bundle-dir", str(BUNDLE), *args],
                          capture_output=True, text=True, cwd=ROOT)


def _record(result: subprocess.CompletedProcess) -> dict:
    """The script prints a human table and then one pretty-printed JSON object."""
    text = result.stdout
    start = text.find("{")
    if start < 0:
        raise AssertionError(text + result.stderr)
    return json.loads(text[start:])


def test_anchors_from_the_bundle_require_the_flag():
    result = _run()
    assert result.returncode == 2, result.stdout + result.stderr
    assert "--allow-unanchored" in (result.stdout + result.stderr)


def test_the_flag_is_recorded_in_the_result():
    result = _run("--allow-unanchored")
    assert result.returncode == 0, result.stdout + result.stderr
    assert _record(result)["anchors"] == "from-bundle"


def test_a_supplied_key_is_recorded_as_supplied():
    published = json.loads((BUNDLE / "provenance.json").read_text())["trust_anchors"]
    result = _run("--supervisor-key", published["supervisor"],
                  "--policy-key", published["policy"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert _record(result)["anchors"] == "supplied"
