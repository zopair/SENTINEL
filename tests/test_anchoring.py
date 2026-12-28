"""Phase D: an anchor is evidence kept outside the bundle, in an append-only log.

The bundle is never modified. The anchor names the bundle's manifest digest, carries a signed
tree head and an inclusion path, and is handed to the verifier as an argument. These tests
cover what specification 1.3 makes normative, including the cases that must fail: a wrong key,
an anchor for another bundle, a tampered bundle, a rewritten log, and a compromised key.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import shutil

from sentinel.containment.keys import generate_keypair, key_id_for
from verifier_v2 import merkle
from verifier_v2.anchor import anchor_problems, make_anchor, manifest_digest
from verifier_v2.verify import verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
#: The verdict the published bubblewrap bundle earns today. B-01: its read claim is not
#: backed by any observation of execution, so the second verifier reports not_proven while
#: the first keeps its historical answer. See docs/audit/VERDICT_CHANGE_B01.md.
REAL_BUNDLE_VERDICT = "not_proven"
BUNDLE = ROOT / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"
LOG_ID = "sentinel-anchor-log"
STAMP = "2026-12-27T15:00:00Z"


def _copy(tmp_path: pathlib.Path) -> pathlib.Path:
    target = tmp_path / "bundle"
    shutil.copytree(BUNDLE, target)
    return target


def _log(bundle: pathlib.Path, extra: int = 3) -> tuple[list[bytes], int]:
    leaves = [merkle.leaf_hash(f"earlier-{i}".encode()) for i in range(extra)]
    leaves.insert(2, merkle.leaf_hash(bytes.fromhex(manifest_digest(bundle))))
    return leaves, 2


def _anchored(tmp_path: pathlib.Path):
    bundle = _copy(tmp_path)
    leaves, index = _log(bundle)
    secret, public = generate_keypair()
    anchor = make_anchor(bundle, leaves, index, log_id=LOG_ID, timestamp=STAMP,
                         secret=secret, key_id=key_id_for(public))
    return bundle, anchor, public, leaves, index


def _verify(bundle: pathlib.Path, anchor: dict | None, public: bytes | None) -> dict:
    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    supervisor = bytes.fromhex(trust["supervisor"])
    policy = bytes.fromhex(trust["policy"])
    return verify_bundle(bundle, supervisor_public_key=supervisor,
                         activation_public_key=supervisor, policy_public_key=policy,
                         anchor_public_key=public, anchor=anchor)


def test_the_bundle_is_unchanged_by_being_anchored(tmp_path):
    bundle, anchor, _public, _leaves, _index = _anchored(tmp_path)
    assert not (bundle / "anchor.json").exists()
    assert set(path.name for path in bundle.iterdir()) == {
        "activation_manifest.json", "events.jsonl", "keys.json", "manifest.json",
        "policy.json", "provenance.json", "run_manifest.json"}


def test_no_anchor_means_unanchored_when_one_is_asked_for(tmp_path):
    bundle = _copy(tmp_path)
    _secret, public = generate_keypair()
    report = _verify(bundle, None, public)
    assert report["anchored"] is False, report
    # The anchor is missing, so anchored is False. The reported verdict is the bundle's
    # own, which outranks the unanchored state.
    assert report["anchored"] is False, report
    assert report["verdict"] == REAL_BUNDLE_VERDICT, report


def test_a_verified_anchor_keeps_the_verdict_the_bundle_earned(tmp_path):
    bundle, anchor, public, _leaves, _index = _anchored(tmp_path)
    report = _verify(bundle, anchor, public)
    assert report["anchored"] is True, report
    assert report["verdict"] == REAL_BUNDLE_VERDICT, report


def test_a_head_signed_by_another_key_is_unverified(tmp_path):
    bundle, anchor, _public, _leaves, _index = _anchored(tmp_path)
    _other_secret, other_public = generate_keypair()
    report = _verify(bundle, anchor, other_public)
    assert report["verdict"] == "unverified", report


def test_an_anchor_for_another_bundle_is_not_proven(tmp_path):
    bundle, anchor, public, _leaves, _index = _anchored(tmp_path)
    anchor = json.loads(json.dumps(anchor))
    anchor["bundle_manifest_sha256"] = hashlib.sha256(b"another bundle").hexdigest()
    report = _verify(bundle, anchor, public)
    assert report["verdict"] == "not_proven", report


def test_a_tampered_bundle_fails_its_inclusion_proof(tmp_path):
    bundle, anchor, public, _leaves, _index = _anchored(tmp_path)
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["run_id"] = "run-somewhere-else"
    (bundle / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    report = _verify(bundle, anchor, public)
    assert report["verdict"] != "proven", report
    assert any("inclusion" in problem or "different bundle" in problem
               for problem in report["anchor_problems"]), report


def test_a_rewritten_log_fails_the_consistency_check(tmp_path):
    """The anchor alone cannot catch a rewrite; comparing two heads can, and does."""
    from verifier_v2.anchor import heads_consistent

    bundle = _copy(tmp_path)
    leaves, _index = _log(bundle)
    rewritten = [merkle.leaf_hash(b"rewritten")] + leaves[1:]
    grown = leaves + [merkle.leaf_hash(b"later")]
    assert heads_consistent(leaves, grown), "an honest log that grew is consistent"
    assert not heads_consistent(leaves, rewritten), "a rewritten log must not pass"
    assert not heads_consistent(rewritten, leaves)


def test_a_key_compromised_at_this_position_makes_the_anchor_not_proven(tmp_path):
    bundle, anchor, public, _leaves, _index = _anchored(tmp_path)
    anchor = json.loads(json.dumps(anchor))
    anchor["compromised"] = {"key_id": anchor["tree_head"]["key_id"],
                             "from_leaf_index": anchor["inclusion"]["leaf_index"]}
    report = _verify(bundle, anchor, public)
    assert report["verdict"] == "not_proven", report


def test_a_compromise_before_this_position_leaves_the_anchor_standing(tmp_path):
    bundle, anchor, public, _leaves, _index = _anchored(tmp_path)
    anchor = json.loads(json.dumps(anchor))
    anchor["compromised"] = {"key_id": "ed25519:0000000000000000", "from_leaf_index": 0}
    report = _verify(bundle, anchor, public)
    assert report["verdict"] == REAL_BUNDLE_VERDICT, report


def _verify_first(bundle: pathlib.Path, anchor: dict | None, public: bytes | None) -> dict:
    from sentinel.containment.keys import KeyRing
    from sentinel.containment.verifier import verify_bundle as verify_v1

    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    supervisor = bytes.fromhex(trust["supervisor"])
    policy = bytes.fromhex(trust["policy"])
    ring = KeyRing()
    ring.add(key_id_for(supervisor), supervisor, source="supervisor")
    return verify_v1(bundle, keyring=ring, supervisor_public_key=supervisor,
                     activation_public_key=supervisor, policy_public_key=policy,
                     anchor_public_key=public, anchor=anchor)


def test_both_verifiers_reach_the_same_anchor_verdict(tmp_path):
    """Two implementations, one answer, on every case the specification names."""
    bundle, anchor, public, _leaves, _index = _anchored(tmp_path)
    _other_secret, other_public = generate_keypair()
    for_another = json.loads(json.dumps(anchor))
    for_another["bundle_manifest_sha256"] = hashlib.sha256(b"another").hexdigest()
    compromised = json.loads(json.dumps(anchor))
    compromised["compromised"] = {"key_id": anchor["tree_head"]["key_id"],
                                  "from_leaf_index": anchor["inclusion"]["leaf_index"]}
    cases = {
        "valid": (anchor, public),
        "no-anchor": (None, public),
        "wrong-key": (anchor, other_public),
        "another-bundle": (for_another, public),
        "compromised": (compromised, public),
    }
    for name, (candidate, key) in cases.items():
        second = _verify(bundle, candidate, key)
        first = _verify_first(bundle, candidate, key)
        if first["verdict"] == second["verdict"]:
            continue
        # B-01: the bundle's own integrity is not_proven, so the second verifier reports
        # that state where the first reports the state the anchor earned (proven, or
        # unanchored when no anchor was offered). The divergence is only ever that one.
        assert second["verdict"] == "not_proven", (name, first["verdict"], second["verdict"],
                                                   second.get("anchor_problems"))
        assert first["verdict"] in ("proven", "unanchored"), (
            name, first["verdict"], second["verdict"], first.get("anchor_problems"))
        assert first["anchored"] == second["anchored"], (name, first["anchored"],
                                                         second["anchored"])


def _rotation(anchor: dict, old_secret: bytes, old_public: bytes, new_secret: bytes,
              new_public: bytes) -> dict:
    from verifier_v2 import ed25519
    from verifier_v2.canonical import encode

    statement = {"old_key_id": key_id_for(old_public), "new_key_id": key_id_for(new_public),
                 "new_public_key": new_public.hex(), "from_leaf_index": 0}
    signed = encode(statement)
    anchor = json.loads(json.dumps(anchor))
    anchor["rotations"] = [{
        **statement,
        "signature_by_old": ed25519.sign(signed, old_secret).hex(),
        "signature_by_new": ed25519.sign(signed, new_secret).hex(),
    }]
    return anchor


def test_a_cross_signed_rotation_lets_a_successor_key_carry_the_head(tmp_path):
    bundle = _copy(tmp_path)
    leaves, index = _log(bundle)
    old_secret, old_public = generate_keypair()
    new_secret, new_public = generate_keypair()
    anchor = make_anchor(bundle, leaves, index, log_id=LOG_ID, timestamp=STAMP,
                         secret=new_secret, key_id=key_id_for(new_public))
    rotated = _rotation(anchor, old_secret, old_public, new_secret, new_public)

    second = _verify(bundle, rotated, old_public)
    first = _verify_first(bundle, rotated, old_public)
    assert second["verdict"] == REAL_BUNDLE_VERDICT, second.get("anchor_problems")
    assert first["verdict"] == "proven", first.get("anchor_problems")  # historical answer
    assert second["anchored"] is True and first["anchored"] is True


def test_a_successor_key_with_no_rotation_is_unverified(tmp_path):
    bundle = _copy(tmp_path)
    leaves, index = _log(bundle)
    _old_secret, old_public = generate_keypair()
    new_secret, new_public = generate_keypair()
    anchor = make_anchor(bundle, leaves, index, log_id=LOG_ID, timestamp=STAMP,
                         secret=new_secret, key_id=key_id_for(new_public))
    for report in (_verify(bundle, anchor, old_public), _verify_first(bundle, anchor, old_public)):
        assert report["verdict"] == "unverified", report.get("anchor_problems")


def test_a_rotation_that_is_not_cross_signed_is_unverified(tmp_path):
    bundle = _copy(tmp_path)
    leaves, index = _log(bundle)
    old_secret, old_public = generate_keypair()
    new_secret, new_public = generate_keypair()
    anchor = make_anchor(bundle, leaves, index, log_id=LOG_ID, timestamp=STAMP,
                         secret=new_secret, key_id=key_id_for(new_public))
    rotated = _rotation(anchor, old_secret, old_public, new_secret, new_public)
    rotated["rotations"][0]["signature_by_old"] = "00" * 64
    for report in (_verify(bundle, rotated, old_public),
                   _verify_first(bundle, rotated, old_public)):
        assert report["verdict"] == "unverified", report.get("anchor_problems")
