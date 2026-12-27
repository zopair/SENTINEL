"""Write a bundle's evidence report, generated from its claims.

The report has three levels: the summary counts, the claims, and the evidence each claim rests
on. Nothing is written by hand; change a claim and the report changes with it.

The trust anchors are taken from the bundle's own provenance unless they are given on the
command line. A bundle's own statement of who to trust is a convenience for a reader who has
no other source, not a substitute for one: a third party checking the bundle should pass
--supervisor-key and --policy-key from a source it trusts.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from verifier_v2.claims import build_claims, render_report  # noqa: E402
from verifier_v2.verify import verify_bundle  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--out", default=None, help="write the markdown report here")
    parser.add_argument("--json-out", default=None, help="write the claims as JSON here")
    parser.add_argument("--title", default="Evidence report")
    parser.add_argument("--supervisor-key", default=None, help="hex public key")
    parser.add_argument("--policy-key", default=None, help="hex public key")
    args = parser.parse_args(argv)

    bundle = pathlib.Path(args.bundle_dir)
    provenance = json.loads((bundle / "provenance.json").read_text())
    anchors = provenance.get("trust_anchors", {})
    supervisor = bytes.fromhex(args.supervisor_key or anchors["supervisor"])
    policy = bytes.fromhex(args.policy_key or anchors["policy"])

    report = verify_bundle(bundle, supervisor_public_key=supervisor,
                           activation_public_key=supervisor, policy_public_key=policy)
    claims = build_claims(bundle, report)
    text = render_report(claims, title=args.title, verdict=report["verdict"])

    if args.out:
        pathlib.Path(args.out).write_text(text)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(
            {"verdict": report["verdict"], "integrity": report["integrity"],
             "completeness": report["completeness"], "claims": claims},
            indent=2, sort_keys=True) + "\n")
    if not args.out and not args.json_out:
        print(text)
    else:
        print(json.dumps({"verdict": report["verdict"], "claims": len(claims),
                          "out": args.out, "json_out": args.json_out}, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
