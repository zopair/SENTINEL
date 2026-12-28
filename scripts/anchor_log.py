"""Append a bundle to the anchoring log and emit its anchor artifact.

The log is a JSON-lines file of what was anchored, in order. The head is a signed statement
about the Merkle tree those entries make. The anchor artifact for one bundle is the head plus
that bundle's inclusion path, and it is kept outside the bundle, as specification 1.3 says.

Usage:
  python scripts/anchor_log.py --bundle-dir artifacts/gen2-observations/x --log anchors/log.jsonl \
      --log-id sentinel-anchor-log --timestamp 2026-12-27T16:00:00Z --generate-key anchors/key
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinel.containment.keys import generate_keypair, key_id_for  # noqa: E402
from verifier_v2 import merkle  # noqa: E402
from verifier_v2.anchor import make_anchor, make_head, manifest_digest  # noqa: E402


def read_log(path) -> list[dict]:
    path = pathlib.Path(path)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _leaves(entries: list[dict]) -> list[bytes]:
    return [merkle.leaf_hash(bytes.fromhex(entry["manifest_sha256"])) for entry in entries]


def _run_id(bundle: pathlib.Path) -> str:
    for line in (bundle / "events.jsonl").read_text().splitlines():
        if line.strip():
            return json.loads(line).get("run_id", "")
    return ""


def append_to_log(bundle_dir, log_path, *, log_id: str, timestamp: str, secret: bytes,
                  key_id: str) -> dict:
    """Record the bundle once, then return its anchor artifact."""
    bundle = pathlib.Path(bundle_dir)
    log = pathlib.Path(log_path)
    log.parent.mkdir(parents=True, exist_ok=True)
    entries = read_log(log)
    digest = manifest_digest(bundle)
    run_id = _run_id(bundle)

    position = next((index for index, entry in enumerate(entries)
                     if entry["manifest_sha256"] == digest and entry["run_id"] == run_id), None)
    if position is None:
        entries.append({"manifest_sha256": digest, "run_id": run_id, "timestamp": timestamp})
        log.write_text("".join(json.dumps(entry, sort_keys=True) + "\n" for entry in entries))
        position = len(entries) - 1

    anchor = make_anchor(bundle, _leaves(entries), position, log_id=log_id,
                         timestamp=timestamp, secret=secret, key_id=key_id, run_id=run_id)
    out = log.parent / f"{run_id}.anchor.json"
    out.write_text(json.dumps(anchor, sort_keys=True, indent=2) + "\n")
    return anchor


def head_for(log_path, *, log_id: str, timestamp: str, secret: bytes, key_id: str) -> dict:
    return make_head(_leaves(read_log(log_path)), log_id=log_id, timestamp=timestamp,
                     secret=secret, key_id=key_id)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--log", default="anchors/log.jsonl")
    parser.add_argument("--log-id", default="sentinel-anchor-log")
    parser.add_argument("--timestamp", required=True)
    parser.add_argument("--generate-key", default=None,
                        help="write a fresh development key pair to <prefix>.key and <prefix>.pub")
    parser.add_argument("--secret-file", default=None,
                        help="a file holding the hex signing key, written by --generate-key")
    args = parser.parse_args(argv)

    if args.generate_key:
        secret, public = generate_keypair()
        pathlib.Path(args.generate_key + ".key").write_text(secret.hex() + "\n")
        pathlib.Path(args.generate_key + ".pub").write_text(public.hex() + "\n")
    elif args.secret_file:
        secret = bytes.fromhex(pathlib.Path(args.secret_file).read_text().strip())
        public = _public_for(secret)
    else:
        parser.error("give --generate-key or --secret-file: the anchoring key is not invented here")

    anchor = append_to_log(args.bundle_dir, args.log, log_id=args.log_id,
                           timestamp=args.timestamp, secret=secret, key_id=key_id_for(public))
    head = head_for(args.log, log_id=args.log_id, timestamp=args.timestamp, secret=secret,
                    key_id=key_id_for(public))
    head_path = pathlib.Path(args.log).parent / f"head-{head['tree_size']}.json"
    head_path.write_text(json.dumps(head, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"anchor": anchor, "head": head, "head_path": str(head_path),
                      "anchor_public_key": public.hex()}, indent=2, sort_keys=True))
    return 0


def _public_for(secret: bytes) -> bytes:
    from sentinel.containment import crypto
    return crypto.public_key(secret)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
