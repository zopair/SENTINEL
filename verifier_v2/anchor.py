"""Anchoring: an append-only log in the shape RFC 9162 describes, kept outside the bundle.

The bundle never changes. An anchor is a separate artifact that names the bundle's manifest
digest, carries the signed head of the log at the moment the bundle was recorded, and carries
the inclusion path that ties that digest to that head. Nothing here imports from ``sentinel``.
"""
from __future__ import annotations

import hashlib
import json
import pathlib

from . import ed25519, merkle
from .canonical import CanonicalError, encode

ANCHOR_VERSION = "1"
HEAD_FIELDS = {"log_id", "tree_size", "root_hash", "timestamp", "key_id", "signature"}
ANCHOR_FIELDS = {"anchor_version", "log_id", "bundle_manifest_sha256", "run_id",
                 "tree_head", "inclusion"}
INCLUSION_FIELDS = {"leaf_index", "leaf_hash", "audit_path"}


def manifest_digest(directory) -> str:
    return hashlib.sha256((pathlib.Path(directory) / "manifest.json").read_bytes()).hexdigest()


def leaf_for(manifest_sha256: str) -> bytes:
    """The leaf a bundle's manifest digest makes: sha256(0x00 || the 32 digest bytes)."""
    return merkle.leaf_hash(bytes.fromhex(manifest_sha256))


def _key_id(public: bytes) -> str:
    return "ed25519:" + hashlib.sha256(bytes(public)).hexdigest()[:16]


def make_head(leaves: list[bytes], *, log_id: str, timestamp: str, secret: bytes,
              key_id: str) -> dict:
    head = {"log_id": log_id, "tree_size": len(leaves), "root_hash": merkle.root_hash(leaves).hex(),
            "timestamp": timestamp}
    head["signature"] = ed25519.sign(encode(head), secret).hex()
    head["key_id"] = key_id
    return head


def make_anchor(directory, leaves: list[bytes], index: int, *, log_id: str, timestamp: str,
                secret: bytes, key_id: str, run_id: str | None = None) -> dict:
    """Build the anchor artifact for one bundle already recorded at ``index`` in ``leaves``."""
    directory = pathlib.Path(directory)
    digest = manifest_digest(directory)
    if run_id is None:
        run_id = ""
        for line in (directory / "events.jsonl").read_text().splitlines():
            if line.strip():
                run_id = json.loads(line).get("run_id", "")
                break
    leaf = leaf_for(digest)
    if leaves[index] != leaf:
        raise ValueError("that leaf is not this bundle's leaf")
    return {
        "anchor_version": ANCHOR_VERSION,
        "log_id": log_id,
        "bundle_manifest_sha256": digest,
        "run_id": run_id,
        "tree_head": make_head(leaves, log_id=log_id, timestamp=timestamp, secret=secret,
                               key_id=key_id),
        "inclusion": {"leaf_index": index, "leaf_hash": leaf.hex(),
                      "audit_path": [node.hex() for node in merkle.inclusion_path(leaves, index)]},
    }


def _rotation_problems(anchor: dict, anchor_public_key: bytes) -> tuple[list[str], dict]:
    """Check any rotation statements the anchor carries, and follow them to the head's key."""
    problems: list[str] = []
    rotations = anchor.get("rotations") or []
    keys = {_key_id(bytes(anchor_public_key)): bytes(anchor_public_key)}
    for record in rotations:
        statement = {key: value for key, value in record.items()
                     if key not in ("signature_by_old", "signature_by_new")}
        old = keys.get(record.get("old_key_id"))
        try:
            new_public = bytes.fromhex(record.get("new_public_key", ""))
        except ValueError:
            problems.append("unverified: a rotation statement carries no usable public key")
            continue
        if old is None:
            problems.append("unverified: a rotation statement starts from an unknown key")
            continue
        try:
            signed = encode(statement)
            old_ok = ed25519.verify(signed, bytes.fromhex(record.get("signature_by_old", "")), old)
            new_ok = ed25519.verify(signed, bytes.fromhex(record.get("signature_by_new", "")),
                                    new_public)
        except (ValueError, CanonicalError):
            problems.append("unverified: a rotation statement cannot be checked")
            continue
        if not (old_ok and new_ok):
            problems.append("unverified: a rotation statement is not signed by both keys")
            continue
        keys.setdefault(record["new_key_id"], new_public)
    head_key_id = (anchor.get("tree_head") or {}).get("key_id")
    if head_key_id not in keys:
        problems.append("unverified: the head names a key this verifier cannot reach")
    return problems, keys


def anchor_problems(manifest_sha256: str, run_id: str, anchor: dict | None,
                    anchor_public_key: bytes) -> list[str]:
    """Every reason this anchor does not hold, each prefixed with the verdict it earns."""
    if anchor is None:
        return ["unanchored: no anchor was supplied for this bundle"]
    if not isinstance(anchor, dict) or set(anchor) - {"rotations", "compromised"} != ANCHOR_FIELDS:
        return ["unverified: the anchor does not carry the fields 1.3 defines"]

    problems: list[str] = []
    if anchor.get("anchor_version") != ANCHOR_VERSION:
        problems.append(f"unverified: anchor_version {anchor.get('anchor_version')!r}")
    head = anchor.get("tree_head") or {}
    inclusion = anchor.get("inclusion") or {}
    if set(head) != HEAD_FIELDS:
        problems.append("unverified: the tree head does not carry the fields 1.3 defines")
    if set(inclusion) != INCLUSION_FIELDS:
        problems.append("unverified: the inclusion proof is not the shape 1.3 defines")
    if problems:
        return problems

    rotation_findings, keys = _rotation_problems(anchor, anchor_public_key)
    problems.extend(rotation_findings)
    head_key = keys.get(head.get("key_id"))
    if head_key is not None:
        try:
            signed = encode({key: value for key, value in head.items()
                             if key not in ("key_id", "signature")})
            if not ed25519.verify(signed, bytes.fromhex(head["signature"]), head_key):
                problems.append("unverified: the tree head signature does not verify")
        except (ValueError, CanonicalError) as exc:
            problems.append(f"unverified: the tree head cannot be canonicalised: {exc}")

    if head.get("log_id") != anchor.get("log_id"):
        problems.append("not_proven: the head belongs to a different log")
    if anchor.get("bundle_manifest_sha256") != manifest_sha256:
        problems.append("not_proven: the anchor is for a different bundle")
    if anchor.get("run_id") != run_id:
        problems.append("not_proven: the anchor names a different run")

    compromised = anchor.get("compromised") or {}
    if compromised and compromised.get("key_id") == head.get("key_id") \
            and inclusion.get("leaf_index", 0) >= compromised.get("from_leaf_index", 0):
        problems.append("not_proven: the anchoring key is declared compromised at or before "
                        "this position")

    try:
        leaf = bytes.fromhex(inclusion["leaf_hash"])
        root = bytes.fromhex(head["root_hash"])
        path = [bytes.fromhex(node) for node in inclusion["audit_path"]]
    except (ValueError, KeyError, TypeError) as exc:
        problems.append(f"not_proven: the inclusion proof cannot be read: {exc}")
        return problems
    if leaf != leaf_for(manifest_sha256):
        problems.append("not_proven: the leaf is not this bundle's manifest digest")
    if not merkle.verify_inclusion(leaf, inclusion["leaf_index"], head["tree_size"], path, root):
        problems.append("not_proven: the inclusion proof does not reach the signed head")
    return problems


def heads_consistent(old_leaves: list[bytes], new_leaves: list[bytes]) -> bool:
    """A log that presents two histories is caught here: the old tree must be a prefix."""
    return merkle.verify_consistency(old_leaves, new_leaves)
