"""A4: the legacy verifier stays frozen, separate, and running.

The point of these tests is not that old evidence is good. It is that old
evidence keeps meaning exactly what it meant, under the rules it was published
with, while the new generation refuses to reinterpret it.
"""

from __future__ import annotations

import hashlib
import pathlib

from sentinel.containment.evidence import verify_evidence_bundle as verify_v1_reference
from sentinel.containment.keys import KeyRing, generate_keypair
from sentinel.containment.verifier import verify_bundle
from sentinel.legacy.verifier_v1 import verify_evidence_bundle as verify_v1_frozen

ROOT = pathlib.Path(__file__).resolve().parents[1]
LEGACY_BUNDLES = ("agent-process-containment", "agent-process-containment-podman",
                  "agent-process-containment-docker",
                  "agent-process-containment-docker-userns-remap")


#: The docker bundle without user-namespace remapping was published as a
#: by-design failure (7 of 8 criteria). Its evidence is intact and its verdict
#: is false; both facts are the record, and neither may be tidied up later.
PUBLISHED_VERDICTS = {
    "agent-process-containment": True,
    "agent-process-containment-podman": True,
    "agent-process-containment-docker": False,
    "agent-process-containment-docker-userns-remap": True,
}


def test_the_frozen_legacy_verifier_reproduces_each_published_verdict():
    for name in LEGACY_BUNDLES:
        directory = ROOT / "artifacts" / name
        if not directory.is_dir():
            continue
        result = verify_v1_frozen(directory)
        assert result["integrity_verified"] is True, (name, result.get("errors"))
        assert result["verified"] is PUBLISHED_VERDICTS[name], (name, result.get("errors"))


def test_the_frozen_verifier_agrees_with_the_original_rules():
    for name in LEGACY_BUNDLES:
        directory = ROOT / "artifacts" / name
        if not directory.is_dir():
            continue
        frozen = verify_v1_frozen(directory)
        reference = verify_v1_reference(directory)
        assert frozen["verified"] == reference["verified"]
        assert frozen["integrity_verified"] == reference["integrity_verified"]
        assert frozen["checked_event_records"] == reference["checked_event_records"]
        assert frozen["checked_scenarios"] == reference["checked_scenarios"]


def test_the_published_bundle_hashes_are_unchanged():
    for name in LEGACY_BUNDLES:
        directory = ROOT / "artifacts" / name
        manifest = directory / "manifest.sha256"
        if not manifest.is_file():
            continue
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            digest, filename = line.split()
            path = directory / filename.strip("*")
            if not path.is_file():
                continue
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            assert actual == digest, f"{name}/{filename} changed"


def test_the_new_verifier_refuses_old_generation_evidence():
    directory = ROOT / "artifacts" / "agent-process-containment"
    if not directory.is_dir():
        return
    secret, public = generate_keypair()
    report = verify_bundle(directory, keyring=KeyRing(), supervisor_public_key=public,
                           activation_public_key=public)
    assert report["verdict"] != "proven", report
    assert report["integrity"] != "proven", report


def test_the_two_verifiers_do_not_depend_on_each_other():
    frozen_source = (ROOT / "sentinel" / "legacy" / "verifier_v1.py").read_text()
    assert "from sentinel" not in frozen_source
    assert "import sentinel" not in frozen_source
    new_source = (ROOT / "sentinel" / "containment" / "verifier.py").read_text()
    assert "legacy" not in new_source
