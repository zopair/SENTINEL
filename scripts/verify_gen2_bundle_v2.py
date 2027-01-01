"""Verify a generation-2 bundle with both verifiers and record both verdicts.

The first verifier keeps its historical answer and its historical rules. The second one
refuses to credit a read that no observation records as executed. This script runs both on
the same bytes, prints them side by side with the identity of what was verified, and decides
whether the result is the expected one for the bundle's schema version.

The pass condition is per schema version, because the two versions make different claims:

- schema 2.0: no read record exists, so the expected verdict is proven.
- schema 2.1: the read record is effect-typed and the tool service records no read effect,
  so a bundle carrying an allowed read with no executed effect must verify not_proven under
  the second verifier, with the named gap. proven there means the defect is back.
- schema 2.2: the read record is an authorisation, so the expected verdict is proven.
- schema 2.3: recorder identity is added, not a new claim; proven is expected.
- schema 2.4: the brokered model transcript is added; its own rule must hold and the expected
  verdict is proven.
- schema 2.5: every effect names the request_id of the decision that authorized it, and the
  binding is checked; a bundle that binds every effect is expected to verify proven, and a
  missing or mismatched id is a failure rather than a difference of opinion.

The script exits non-zero when the second verifier's verdict is not the expected one for
that schema, or when it reports proven on a bundle that carries the unobserved read.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sentinel.containment.keys import KeyRing, key_id_for  # noqa: E402
from sentinel.containment.verifier import verify_bundle as verify_v1  # noqa: E402
from verifier_v2 import verify_bundle as verify_v2  # noqa: E402

#: The verdict the second verifier must reach, per schema version.
EXPECTED_V2 = {"2.0": "proven", "2.1": "not_proven", "2.2": "proven", "2.3": "proven",
               "2.4": "proven", "2.5": "proven"}

#: The phrase the second verifier uses when a read's execution was not observed.
UNOBSERVED_MARKER = "records whether it executed"


def expected_verdict(schema_version: str) -> str:
    """What the second verifier must say about a bundle of this schema version."""
    if schema_version not in EXPECTED_V2:
        raise SystemExit(f"unknown schema version {schema_version!r}: the pass condition is "
                         f"defined only for {sorted(EXPECTED_V2)}")
    return EXPECTED_V2[schema_version]


def carries_unobserved_read(rows: list[dict]) -> bool:
    """Whether any allowed read in these events has no executed effect behind it."""
    executed = {(row["details"].get("action"), row["details"].get("resource"))
                for row in rows
                if row.get("event_type") == "mediated_effect"
                and (row.get("details") or {}).get("executed") is True}
    allowed = [(row["details"].get("action"), row["details"].get("resource"))
               for row in rows
               if row.get("event_type") == "read_effect"
               and (row.get("details") or {}).get("allowed") is True]
    return any(pair not in executed for pair in allowed)


def decide(schema_version: str, v2_verdict: str, v2_problems: list[str],
           has_unobserved_read: bool) -> tuple[bool, str]:
    """Whether this result passes, and why. The rule lives here so a test can pin it."""
    expected = expected_verdict(schema_version)
    if v2_verdict != expected:
        return False, (f"the second verifier said {v2_verdict!r}; schema {schema_version} "
                       f"expects {expected!r}")
    if has_unobserved_read and v2_verdict == "proven":
        return False, ("the bundle carries an allowed read with no executed effect and the "
                       "second verifier still called it proven")
    if schema_version == "2.1" and not any(UNOBSERVED_MARKER in p for p in v2_problems):
        return False, ("schema 2.1 must name the unobserved read; the second verifier did "
                       "not")
    return True, f"schema {schema_version}: the second verifier said {v2_verdict!r} as expected"


def _file_sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--allow-unanchored", action="store_true",
                        help="use the bundle's own published anchors (reproducibility only)")
    parser.add_argument("--supervisor-key", help="the supervisor's public key, hex, from a source "
                                                 "outside the bundle")
    parser.add_argument("--policy-key", help="the policy signer's public key, hex, from a source "
                                             "outside the bundle")
    args = parser.parse_args(argv)

    directory = pathlib.Path(args.bundle_dir)
    provenance = json.loads((directory / "provenance.json").read_text())
    published = provenance.get("trust_anchors") or {}
    if args.supervisor_key:
        # The only mode in which the keys are not the bundle's own word for who wrote it.
        anchors = "supplied"
        supervisor = bytes.fromhex(args.supervisor_key)
        policy = bytes.fromhex(args.policy_key) if args.policy_key else None
    elif args.allow_unanchored:
        anchors = "from-bundle"
        if not published.get("supervisor"):
            print(json.dumps({"error": "the bundle publishes no supervisor anchor"}))
            return 2
        supervisor = bytes.fromhex(published["supervisor"])
        policy = bytes.fromhex(published["policy"]) if published.get("policy") else None
    else:
        print(json.dumps({
            "error": "no trust anchor supplied",
            "detail": "pass --supervisor-key (and --policy-key) with keys from outside the bundle, "
                      "or --allow-unanchored to verify the bundle against its own published keys, "
                      "which proves internal consistency and nothing about authorship"}))
        return 2
    ring = KeyRing()
    ring.add(key_id_for(supervisor), supervisor, source="supervisor")

    rows = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()
            if line.strip()]
    versions = sorted({row.get("schema_version") for row in rows})
    schema_version = versions[0] if len(versions) == 1 else ",".join(str(v) for v in versions)

    first = verify_v1(directory, keyring=ring, supervisor_public_key=supervisor,
                      activation_public_key=supervisor, policy_public_key=policy)
    second = verify_v2(directory, supervisor_public_key=supervisor,
                       activation_public_key=supervisor, policy_public_key=policy)

    root = pathlib.Path(__file__).resolve().parents[1]
    record = {
        "bundle": str(directory),
        "anchors": anchors,
        "bundle_sha256": {"events.jsonl": _file_sha256(directory / "events.jsonl"),
                          "manifest.json": _file_sha256(directory / "manifest.json")},
        "source_tree_sha": os.environ.get("GITHUB_SHA") or _git_head(root),
        "schema_version": schema_version,
        "verifier_sha256": {
            "v1": _file_sha256(root / "sentinel" / "containment" / "verifier.py"),
            "v2": _file_sha256(root / "verifier_v2" / "verify.py"),
        },
        "v1_verdict": first["verdict"],
        "v2_verdict": second["verdict"],
        "v2_integrity_problems": second.get("integrity_problems", [])[:5],
        # The unobserved read is a claim-sufficiency finding, not an integrity one; the step
        # reads both lists because the rule is that the verifier names it somewhere.
        "v2_claim_sufficiency_problems": second.get("claim_sufficiency_problems", [])[:5],
        "carries_unobserved_read": carries_unobserved_read(rows),
        "expected_v2": expected_verdict(schema_version),
    }
    passed, why = decide(schema_version, second["verdict"],
                         list(second.get("integrity_problems", []))
                         + list(second.get("claim_sufficiency_problems", [])),
                         record["carries_unobserved_read"])
    record["passed"] = passed
    record["why"] = why
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0 if passed else 1


def _git_head(root: pathlib.Path) -> str:
    import subprocess
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


if __name__ == "__main__":
    raise SystemExit(main())
