"""Every phase: the evidence already published must still be exactly what it was.

A reference bundle is a fixed record. This check pins every file's digest in
specs/reference_bundles.json and fails the suite the moment one byte of any of them changes,
so an overwrite is caught by the tests rather than noticed later.
"""
from __future__ import annotations

import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PINNED = ROOT / "specs" / "reference_bundles.json"


def test_every_published_bundle_file_is_byte_identical_to_its_pinned_digest():
    pinned = json.loads(PINNED.read_text())
    assert pinned, "the pin is empty"
    problems = []
    for bundle, files in pinned.items():
        for name, digest in files.items():
            path = ROOT / bundle / name
            if not path.is_file():
                problems.append(f"{bundle}/{name} is missing")
            elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                problems.append(f"{bundle}/{name} changed")
    assert not problems, problems


def test_the_pin_covers_the_four_published_reference_bundles():
    pinned = json.loads(PINNED.read_text())
    for backend in ("agent-process-containment", "agent-process-containment-podman",
                    "agent-process-containment-docker",
                    "agent-process-containment-docker-userns-remap"):
        assert f"artifacts/gen2/{backend}" in pinned, backend


def _published_bundles() -> list[pathlib.Path]:
    """Every bundle directory the repository publishes, found from its manifest."""
    found = []
    for manifest in (ROOT / "artifacts").rglob("manifest.*"):
        if manifest.name in ("manifest.sha256", "manifest.json"):
            found.append(manifest.parent)
    return sorted(found)


def test_the_pin_covers_every_published_bundle():
    """A bundle added without a pin is a bundle nothing protects."""
    pinned = json.loads(PINNED.read_text())
    missing = [str(path.relative_to(ROOT)) for path in _published_bundles()
               if str(path.relative_to(ROOT)) not in pinned]
    assert not missing, missing
