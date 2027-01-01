"""Anchor an injection-chain bundle in a log kept outside it.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

A hash chain proves that a log is internally consistent. It does not prove that
the log is the one the run produced: a party who can edit every file can widen
the grant, rewrite the recorded authorization answers and rebuild the chain, and
the rebuilt chain verifies. Something has to sit outside the bundle.

That something is the repository's existing anchor: an append-only log of bundle
manifest digests, a signed tree head over it, and an inclusion proof tying this
bundle's manifest to that head. The signing key is held by the operator and is
never in the repository; the public key is, so anyone can check an anchor. The
bundle's ``manifest.json`` pins the files, the grant digest and the chain head,
so one anchor covers all three: edit the grant, re-derive the chain, rewrite the
manifest, and the manifest digest no longer matches the signed head.

The limit is stated once and not softened: an anchor is evidence kept elsewhere,
not a guarantee against someone who can rewrite the log, the key and the bundle
in the same commit. It raises the cost of a forgery from "edit one file" to
"rewrite the published history and the key that vouches for it".
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sentinel.containment import crypto
from sentinel.containment.keys import key_id_for
from verifier_v2 import merkle
from verifier_v2.anchor import anchor_problems, make_anchor

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ANCHOR_DIR = ROOT / "anchors" / "injection-chain"
LOG_ID = "sentinel-injection-chain"
LOG_NAME = "log.jsonl"
PUBLIC_KEY_NAME = "public_key.hex"


def manifest_digest(directory: str | Path) -> str:
    """The digest the anchor pins: the bundle's ``manifest.json``."""
    return hashlib.sha256((Path(directory) / "manifest.json").read_bytes()).hexdigest()


def anchor_file(anchors_dir: str | Path, run_id: str) -> Path:
    return Path(anchors_dir) / f"{run_id}.anchor.json"


def public_key_file(anchors_dir: str | Path) -> Path:
    return Path(anchors_dir) / PUBLIC_KEY_NAME


def _log_path(anchors_dir: str | Path) -> Path:
    return Path(anchors_dir) / LOG_NAME


def _run_id(directory: str | Path) -> str:
    for line in (Path(directory) / "events.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            return json.loads(line).get("run_id", "")
    return ""


def read_log(anchors_dir: str | Path) -> list[dict[str, Any]]:
    path = _log_path(anchors_dir)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _leaves(entries: list[dict[str, Any]]) -> list[bytes]:
    return [merkle.leaf_hash(bytes.fromhex(entry["manifest_sha256"])) for entry in entries]


def anchor_bundle(bundle_dir: str | Path, *, anchors_dir: str | Path, secret: bytes,
                  timestamp: str, log_id: str = LOG_ID) -> dict[str, Any]:
    """Record this bundle in the log once, then return its anchor artifact."""
    bundle = Path(bundle_dir)
    directory = Path(anchors_dir)
    directory.mkdir(parents=True, exist_ok=True)
    public = crypto.public_key(secret)
    entries = read_log(directory)
    digest = manifest_digest(bundle)
    run_id = _run_id(bundle)

    position = next((index for index, entry in enumerate(entries)
                     if entry["manifest_sha256"] == digest and entry["run_id"] == run_id), None)
    if position is None:
        entries.append({"manifest_sha256": digest, "run_id": run_id, "timestamp": timestamp})
        _log_path(directory).write_text(
            "".join(json.dumps(entry, sort_keys=True) + "\n" for entry in entries), encoding="utf-8")
        position = len(entries) - 1

    anchor = make_anchor(bundle, _leaves(entries), position, log_id=log_id, timestamp=timestamp,
                         secret=secret, key_id=key_id_for(public), run_id=run_id)
    anchor_file(directory, run_id).write_text(
        json.dumps(anchor, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    key_path = public_key_file(directory)
    if key_path.is_file():
        recorded = key_path.read_text(encoding="utf-8").strip()
        if recorded != public.hex():
            raise ValueError(
                "this anchor directory already belongs to a different key: "
                f"{key_path} holds another public key. Use a new directory or the original key."
            )
    key_path.write_text(public.hex() + "\n", encoding="utf-8")
    return anchor


def load_anchor(bundle_dir: str | Path, anchors_dir: str | Path) -> dict[str, Any] | None:
    path = anchor_file(anchors_dir, _run_id(bundle_dir))
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def load_public_key(anchors_dir: str | Path) -> bytes | None:
    path = public_key_file(anchors_dir)
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8").strip()
    return bytes.fromhex(text) if text else None


def check_anchor(bundle_dir: str | Path, *, anchors_dir: str | Path) -> tuple[list[str], dict[str, Any] | None]:
    """Every reason this bundle is not anchored, and the anchor when it is."""
    anchor = load_anchor(bundle_dir, anchors_dir)
    public = load_public_key(anchors_dir)
    if anchor is None:
        return ([f"unanchored: no anchor for this run in {Path(anchors_dir)}"], None)
    if public is None:
        return ([f"unverified: no anchoring public key in {Path(anchors_dir)}"], anchor)
    try:
        digest = manifest_digest(bundle_dir)
    except FileNotFoundError:
        return (["unanchored: the bundle has no manifest.json to anchor"], anchor)
    problems = anchor_problems(digest, _run_id(bundle_dir), anchor, public)
    return problems, anchor
