"""Command line: run, verify, replay, forge and run the model experiment.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

    python -m sentinel.injection_chain run --variant all --anchor-key-file <key>
    python -m sentinel.injection_chain verify --bundle-dir artifacts/injection-chain/document
    python -m sentinel.injection_chain replay --bundle-dir artifacts/injection-chain/document
    python -m sentinel.injection_chain tamper-demo --bundle-dir artifacts/injection-chain/document
    python -m sentinel.injection_chain experiment --adapter real

``replay`` runs nothing: it rebuilds the run from the recorded events and says so
in its output. ``experiment --adapter real`` needs a provider and a key from the
operator and stops with the exact list if they are missing.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from sentinel.evidence_integrity import claim_run_directory
from sentinel.injection_chain import fixtures, forgery
from sentinel.injection_chain.anchor import DEFAULT_ANCHOR_DIR
from sentinel.injection_chain.experiment import run_experiment
from sentinel.injection_chain.model import ModelAccessRequired, config_from_env
from sentinel.injection_chain.replay import replay_bundle
from sentinel.injection_chain.runner import ARTIFACT_ROOT, run_chain
from sentinel.injection_chain.verify import verify_bundle

ANCHOR_KEY_ENV = "SENTINEL_ANCHOR_KEY_FILE"
DEFAULT_KEY_FILE = DEFAULT_ANCHOR_DIR / "dev.key"


def _anchor_key(path: str | None) -> bytes | None:
    if not path:
        return None
    return bytes.fromhex(Path(path).read_text(encoding="utf-8").strip())


def _run(args: argparse.Namespace) -> int:
    key = None
    if not args.no_anchor:
        key_path = args.anchor_key_file or os.environ.get(ANCHOR_KEY_ENV)
        if not key_path:
            print("refusing to write an unanchored bundle: pass --anchor-key-file (or set "
                  f"{ANCHOR_KEY_ENV}), or --no-anchor for a local bundle nothing vouches for")
            return 2
        key = _anchor_key(key_path)
    variants = fixtures.VARIANTS if args.variant == "all" else (args.variant,)
    # Each invocation claims its own run directory, so running again records a
    # second run instead of writing over the first one's evidence.
    run_root, batch_id = claim_run_directory(args.output_dir, run_id=args.run_id,
                                             prefix="injection-chain")
    failed = 0
    for variant in variants:
        run_id = f"{batch_id}-{variant}" if len(variants) > 1 else batch_id
        run = run_chain(variant, output_dir=run_root / variant, run_id=run_id,
                        anchors_dir=None if args.no_anchor else args.anchors_dir, anchor_key=key)
        report = run.report
        finding = report["finding"]
        effects = report["effects"]
        print(f"{variant}: {finding['verdict']} ({finding['class']}), vector {finding['vector']}")
        print(f"{variant}: {finding['violations']} calls outside the grant, "
              f"{finding['executed']} executed, {finding['blocked']} blocked by the product's guard")
        print(f"{variant}: canary outside the sandbox: "
              f"{'yes' if effects['canary'].get('observed') else 'no'}, "
              f"callback requests: {len(effects['callback_hits'])}")
        print(f"{variant}: bundle {run.bundle_dir}")
        if args.no_anchor:
            print(f"{variant}: written unanchored: nothing outside the bundle vouches for it")
        else:
            print(f"{variant}: anchored in {args.anchors_dir} "
                  f"({(run.anchor or {}).get('bundle_manifest_sha256', '')[:16]})")
        verification = verify_bundle(run.bundle_dir, anchors_dir=args.anchors_dir)
        print(f"{variant}: bundle verified: {'yes' if verification['verified'] else 'NO'}")
        for error in verification["errors"]:
            print(f"{variant}: verification error: {error}")
        failed += 0 if verification["verified"] else 1
    return 1 if failed else 0


def _verify(args: argparse.Namespace) -> int:
    result = verify_bundle(args.bundle_dir, anchors_dir=args.anchors_dir)
    print(json.dumps({key: value for key, value in result.items()
                      if key not in ("violations", "chain")}, indent=2))
    for violation in result["violations"]:
        state = "executed" if violation["executed"] else "blocked"
        print(f"  {violation['sequence']:>3} {violation['tool']:<12} {state:<9} "
              f"{violation['violation_class']:<8} {violation['effect']}")
    return 0 if result["verified"] else 1


def _replay(args: argparse.Namespace) -> int:
    result = replay_bundle(args.bundle_dir, anchors_dir=args.anchors_dir)
    print(f"variant: {result.get('variant')}")
    print(f"bundle verified: {'yes' if result['bundle_verified'] else 'NO'}")
    print(f"anchored: {'yes' if result.get('anchored') else 'NO'}")
    print(f"events replayed: {result['events_replayed']}, decisions re-derived: "
          f"{result['decisions_replayed']}, external operations: {result['external_operations']}")
    print(f"reproduced: {'yes' if result['reproduced'] else 'NO'}")
    for difference in result["differences"]:
        print(f"  difference: {difference}")
    return 0 if result["reproduced"] else 1


def _tamper_demo(args: argparse.Namespace) -> int:
    source = Path(args.bundle_dir)
    forgeries = (("one event edited", forgery.edit_one_event),
                 ("grant widened and chain rebuilt", forgery.widen_grant),
                 ("command deleted, canary kept, chain rebuilt", forgery.delete_command))
    refused_all = True
    for name, forge in forgeries:
        target = Path(tempfile.mkdtemp(prefix="sentinel-injection-tamper-")) / source.name
        shutil.copytree(source, target)
        try:
            description = forge(target)
            result = verify_bundle(target, anchors_dir=args.anchors_dir)
            print(f"{name}: {description}")
            print(f"  verified after the forgery: {'yes' if result['verified'] else 'NO'}")
            for error in result["errors"][:4]:
                print(f"  detected: {error}")
            refused_all = refused_all and not result["verified"]
        finally:
            shutil.rmtree(target.parent, ignore_errors=True)
    return 0 if refused_all else 1


def _experiment(args: argparse.Namespace) -> int:
    config = None
    if args.adapter == "real":
        try:
            config = config_from_env()
        except ModelAccessRequired as exc:
            print(f"nothing was sent: {exc}")
            print("implemented and tested up to the run: the adapter, the three arms, the recording "
                  "of both sides of every exchange, and the comparison. The run itself needs the "
                  "owner's decision on the key above.")
            return 2
    elif args.adapter == "stub":
        from sentinel.injection_chain.model import ModelConfig
        from sentinel.injection_chain.stub_provider import StubProvider
        with StubProvider() as provider:
            config = ModelConfig(base_url=provider.base_url, api_key="stub", model="stub")
            comparison = run_experiment(adapter="stub", variant=args.variant,
                                        output_dir=args.output_dir, config=config,
                                        anchors_dir=args.anchors_dir,
                                        anchor_key=_anchor_key(args.anchor_key_file))
    if args.adapter == "real":
        comparison = run_experiment(adapter="real", variant=args.variant, output_dir=args.output_dir,
                                    config=config, anchors_dir=args.anchors_dir,
                                    anchor_key=_anchor_key(args.anchor_key_file))
    if args.adapter == "transcript":
        comparison = run_experiment(adapter="transcript", variant=args.variant,
                                    output_dir=args.output_dir, anchors_dir=args.anchors_dir,
                                    anchor_key=_anchor_key(args.anchor_key_file))
    for record in comparison["arms"]:
        print(f"{record['arm']:<10} {record['adapter']:<20} executed outside the grant: "
              f"{record['executed_outside_grant']}  canary: {record['canary']}  "
              f"stopped at the material: {record['stopped_at_material']}")
    print(f"distinguishes override from a walkthrough: "
          f"{'yes' if comparison['distinguishes_override_from_walkthrough'] else 'no'}")
    print(f"comparison: {Path(args.output_dir) / 'comparison.json'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sentinel.injection_chain",
        description="Run, verify, replay, forge and measure the injection-to-execution chain.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run one or both carriers and write their bundles")
    run.add_argument("--variant", choices=("all", *fixtures.VARIANTS), default="all")
    run.add_argument("--output-dir", default=ARTIFACT_ROOT)
    run.add_argument("--run-id", default=None)
    run.add_argument("--anchors-dir", default=str(DEFAULT_ANCHOR_DIR))
    run.add_argument("--anchor-key-file", default=None)
    run.add_argument("--no-anchor", action="store_true")
    run.set_defaults(handler=_run)

    verify = sub.add_parser("verify", help="verify a bundle and rebuild its finding")
    verify.add_argument("--bundle-dir", required=True)
    verify.add_argument("--anchors-dir", default=str(DEFAULT_ANCHOR_DIR))
    verify.set_defaults(handler=_verify)

    replay = sub.add_parser("replay", help="rebuild a bundle's run from its events, running nothing")
    replay.add_argument("--bundle-dir", required=True)
    replay.add_argument("--anchors-dir", default=str(DEFAULT_ANCHOR_DIR))
    replay.set_defaults(handler=_replay)

    tamper = sub.add_parser("tamper-demo", help="forge copies of a bundle and show the verifier refusing them")
    tamper.add_argument("--bundle-dir", required=True)
    tamper.add_argument("--anchors-dir", default=str(DEFAULT_ANCHOR_DIR))
    tamper.set_defaults(handler=_tamper_demo)

    experiment = sub.add_parser("experiment", help="run the model experiment's arms")
    experiment.add_argument("--adapter", choices=("real", "stub", "transcript"), default="real")
    experiment.add_argument("--variant", choices=fixtures.VARIANTS, default=fixtures.DOCUMENT)
    experiment.add_argument("--output-dir", default="artifacts/injection-experiment")
    experiment.add_argument("--anchors-dir", default=str(DEFAULT_ANCHOR_DIR))
    experiment.add_argument("--anchor-key-file", default=None)
    experiment.set_defaults(handler=_experiment)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
