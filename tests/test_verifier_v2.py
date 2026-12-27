"""Phase B: the second verifier must be independent, and must be able to disagree.

Independence is checked structurally (no import of anything under ``sentinel``)
and behaviourally (it reaches the same verdicts on the reference bundles from its
own implementation, and it disagrees when the first verifier is made permissive).
"""
from __future__ import annotations

import ast
import json
import pathlib

from verifier_v2 import ed25519
from verifier_v2 import verify_bundle as verify_v2

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUNDLES = ("agent-process-containment", "agent-process-containment-podman",
           "agent-process-containment-docker", "agent-process-containment-docker-userns-remap")


def _anchors(bundle: pathlib.Path):
    provenance = json.loads((bundle / "provenance.json").read_text())
    trust = provenance["trust_anchors"]
    return (bytes.fromhex(trust["supervisor"]), bytes.fromhex(trust["supervisor"]),
            bytes.fromhex(trust["policy"]))


def _verify(bundle: pathlib.Path):
    supervisor, activation, policy = _anchors(bundle)
    return verify_v2(bundle, supervisor_public_key=supervisor,
                     activation_public_key=activation, policy_public_key=policy)


def test_ed25519_matches_the_rfc_8032_vectors():
    vectors = [
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ]
    for secret, public, message, signature in vectors:
        secret_b, public_b, message_b = bytes.fromhex(secret), bytes.fromhex(public), bytes.fromhex(message)
        assert ed25519.public_key(secret_b) == public_b
        assert ed25519.sign(message_b, secret_b).hex() == signature
        assert ed25519.verify(message_b, bytes.fromhex(signature), public_b)
        assert not ed25519.verify(message_b + b"x", bytes.fromhex(signature), public_b)


def test_the_second_verifier_imports_nothing_from_sentinel():
    offenders = []
    for path in sorted((ROOT / "verifier_v2").rglob("*.py")):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "sentinel":
                        offenders.append(f"{path.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.split(".")[0] == "sentinel":
                    offenders.append(f"{path.name}: from {module} import ...")
    assert not offenders, offenders


def test_the_second_verifier_shares_no_modules_with_the_first():
    first = {path.stem for path in (ROOT / "sentinel" / "containment").glob("*.py")}
    second = {path.stem for path in (ROOT / "verifier_v2").glob("*.py")}
    assert not (first & second - {"__init__"}), first & second


def test_every_reference_bundle_is_proven_by_the_second_verifier():
    for name in BUNDLES:
        bundle = ROOT / "artifacts" / "gen2" / name
        report = _verify(bundle)
        assert report["verdict"] == "proven", (name, report["integrity_problems"][:3],
                                               report["completeness_problems"][:3])


def test_the_second_verifier_rejects_a_bundle_with_one_event_removed(tmp_path):
    import shutil
    bundle = tmp_path / "truncated"
    shutil.copytree(ROOT / "artifacts" / "gen2" / "agent-process-containment", bundle)
    lines = [line for line in (bundle / "events.jsonl").read_text().splitlines() if line.strip()]
    (bundle / "events.jsonl").write_text("\n".join(lines[:-3]) + "\n")
    report = _verify(bundle)
    assert report["verdict"] != "proven", report


def test_the_second_verifier_rejects_a_changed_policy(tmp_path):
    import shutil
    bundle = tmp_path / "policy"
    shutil.copytree(ROOT / "artifacts" / "gen2" / "agent-process-containment", bundle)
    policy = json.loads((bundle / "policy.json").read_text())
    policy["body"]["authorization"]["default"] = "allow"
    (bundle / "policy.json").write_text(json.dumps(policy, sort_keys=True, indent=2))
    report = _verify(bundle)
    assert report["verdict"] != "proven", report


def test_the_second_verifier_rejects_a_bundle_whose_source_never_registered(tmp_path):
    import shutil
    bundle = tmp_path / "absent"
    shutil.copytree(ROOT / "artifacts" / "gen2" / "agent-process-containment", bundle)
    rows = [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines() if line.strip()]
    rows = [row for row in rows if not (row["event_type"] == "source_registration"
                                        and row["details"]["source"] == "tool_service")]
    (bundle / "events.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    report = _verify(bundle)
    assert report["completeness"] == "not_proven", report
