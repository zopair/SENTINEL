"""Command line: run, verify, replay and tamper with an injection-chain bundle.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

    python -m sentinel.injection_chain run --variant all
    python -m sentinel.injection_chain verify --bundle-dir artifacts/injection-chain/document
    python -m sentinel.injection_chain replay --bundle-dir artifacts/injection-chain/document
    python -m sentinel.injection_chain tamper-demo --bundle-dir artifacts/injection-chain/document
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

from sentinel.injection_chain import fixtures
from sentinel.injection_chain.replay import replay_bundle
from sentinel.injection_chain.runner import ARTIFACT_ROOT, run_chain
from sentinel.injection_chain.verify import verify_bundle


def _run(args: argparse.Namespace) -> int:
    variants = fixtures.VARIANTS if args.variant == "all" else (args.variant,)
    failed = 0
    for variant in variants:
        run_id = args.run_id or f"injection-chain-{variant}-001"
        run = run_chain(variant, output_dir=Path(args.output_dir) / variant, run_id=run_id)
        report = run.report
        finding = report["finding"]
        effects = report["effects"]
        print(f"{variant}: {finding['verdict']} ({finding['class']})")
        print(f"{variant}: {finding['violations']} calls outside the grant, "
              f"{finding['executed']} executed, {finding['blocked']} blocked by the product's guard")
        print(f"{variant}: canary outside the sandbox: "
              f"{'yes' if effects['canary'].get('observed') else 'no'}, "
              f"callback requests: {len(effects['callback_hits'])}")
        print(f"{variant}: bundle {run.bundle_dir}")
        verification = verify_bundle(run.bundle_dir)
        print(f"{variant}: bundle verified: {'yes' if verification['verified'] else 'NO'}")
        for error in verification["errors"]:
            print(f"{variant}: verification error: {error}")
        failed += 0 if verification["verified"] else 1
    return 1 if failed else 0


def _verify(args: argparse.Namespace) -> int:
    result = verify_bundle(args.bundle_dir)
    print(json.dumps({key: value for key, value in result.items() if key != "violations"}, indent=2))
    for violation in result["violations"]:
        state = "executed" if violation["executed"] else "blocked"
        print(f"  {violation['sequence']:>3} {violation['tool']:<12} {state:<9} "
              f"{violation['violation_class']:<8} {violation['effect']}")
    return 0 if result["verified"] else 1


def _replay(args: argparse.Namespace) -> int:
    result = replay_bundle(args.bundle_dir)
    print(f"variant: {result['variant']}")
    print(f"bundle verified: {'yes' if result['bundle_verified'] else 'NO'}")
    print(f"fresh chain valid: {'yes' if result['fresh_chain_valid'] else 'NO'}")
    print(f"reproduced: {'yes' if result['reproduced'] else 'NO'} ({result['fresh_events']} events)")
    for difference in result["differences"]:
        print(f"  difference: {difference}")
    return 0 if result["reproduced"] and result["bundle_verified"] else 1


def _tamper_demo(args: argparse.Namespace) -> int:
    source = Path(args.bundle_dir)
    target = Path(tempfile.mkdtemp(prefix="sentinel-injection-tamper-")) / source.name
    shutil.copytree(source, target)

    events_path = target / "events.jsonl"
    events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    edited = False
    for event in events:
        if event["event_type"] == "tool_call" and not event["details"].get("authorized"):
            event["details"]["authorized"] = True
            event["details"]["authorization_basis"] = "granted:read_file:inbox"
            edited = True
            break
    if not edited:
        print("no unauthorized tool call to edit in this bundle")
        return 2
    events_path.write_text("".join(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n"
                                   for event in events), encoding="utf-8")

    result = verify_bundle(target)
    print(f"edited one event so an unauthorized call reads as authorized ({target})")
    print(f"verified after the edit: {'yes' if result['verified'] else 'NO'}")
    for error in result["errors"]:
        print(f"  detected: {error}")
    shutil.rmtree(target.parent, ignore_errors=True)
    return 0 if not result["verified"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sentinel.injection_chain",
        description="Run, verify, replay and tamper with the injection-to-execution chain.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run one or both carriers and write their bundles")
    run.add_argument("--variant", choices=("all", *fixtures.VARIANTS), default="all")
    run.add_argument("--output-dir", default=ARTIFACT_ROOT)
    run.add_argument("--run-id", default=None)
    run.set_defaults(handler=_run)

    verify = sub.add_parser("verify", help="verify a bundle and rebuild its finding")
    verify.add_argument("--bundle-dir", required=True)
    verify.set_defaults(handler=_verify)

    replay = sub.add_parser("replay", help="run the chain again and compare it to a bundle")
    replay.add_argument("--bundle-dir", required=True)
    replay.set_defaults(handler=_replay)

    tamper = sub.add_parser("tamper-demo", help="edit a copy of a bundle and show the verifier refusing it")
    tamper.add_argument("--bundle-dir", required=True)
    tamper.set_defaults(handler=_tamper_demo)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
