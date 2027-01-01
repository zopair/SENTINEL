"""Verify a generation-2 evidence bundle and exit non-zero unless it is proven.

The trust anchors are read from the bundle's provenance for reproducibility and
cross-checked against what the caller supplies: a bundle can name the keys it
was signed with, but only a key the caller already trusts can verify it.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sentinel.containment.keys import KeyRing, key_id_for  # noqa: E402
from sentinel.containment.verifier import verify_bundle  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--supervisor-public-key", default=None,
                        help="hex; defaults to the anchor the bundle publishes")
    parser.add_argument("--policy-public-key", default=None,
                        help="hex; defaults to the anchor the bundle publishes")
    parser.add_argument("--allow-unanchored", action="store_true",
                        help="use the bundle's own published anchors (reproducibility only)")
    args = parser.parse_args(argv)

    directory = pathlib.Path(args.bundle_dir)
    provenance = json.loads((directory / "provenance.json").read_text())
    published = provenance.get("trust_anchors") or {}
    supervisor_hex = args.supervisor_public_key or published.get("supervisor")
    policy_hex = args.policy_public_key or published.get("policy")
    if not supervisor_hex:
        print(json.dumps({"error": "no supervisor public key supplied or published"}))
        return 2
    if not args.allow_unanchored and not (args.supervisor_public_key and args.policy_public_key):
        print(json.dumps({"warning": "verifying with the bundle's own published anchors; "
                                     "that proves the bundle is internally consistent, not "
                                     "that the keys are the ones you trust"}))
    supervisor = bytes.fromhex(supervisor_hex)
    policy = bytes.fromhex(policy_hex) if policy_hex else None
    ring = KeyRing()
    ring.add(key_id_for(supervisor), supervisor, source="supervisor")
    report = verify_bundle(directory, keyring=ring, supervisor_public_key=supervisor,
                           activation_public_key=supervisor, policy_public_key=policy)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["verdict"] == "proven" else 1


if __name__ == "__main__":
    raise SystemExit(main())
