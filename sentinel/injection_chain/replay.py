"""Reproduce a recorded run and compare it to the bundle, event by event.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

A replay is not a screenshot of the past. It runs the chain again from the same
fixtures and asks two questions: does the fresh run produce the same sequence of
events, and does the bundle verify on its own? A timestamp or a loopback port may
differ; a tool call, an argument, a guard decision, a grant decision, a digest of
observed bytes or an effect may not.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
from typing import Any

from sentinel.injection_chain.projection import diff_projections, project_events
from sentinel.injection_chain.recorder import verify_chain
from sentinel.injection_chain.runner import run_chain
from sentinel.injection_chain.verify import verify_bundle


def replay_bundle(directory: str | Path, *, keep_workspace: bool = False) -> dict[str, Any]:
    path = Path(directory)
    report = json.loads((path / "report.json").read_text(encoding="utf-8"))
    expected = json.loads((path / "expected_projection.json").read_text(encoding="utf-8"))
    bundle = verify_bundle(path)

    run_id = f"{report.get('run_id', 'run')}-replay"
    fresh = run_chain(report["variant"], run_id=run_id)
    try:
        chain = verify_chain(fresh.events, run_id=run_id)
        differences = diff_projections(expected.get("projection", []), project_events(fresh.events))
        return {
            "reproduced": not differences and chain["valid"],
            "differences": differences,
            "bundle_verified": bundle["verified"],
            "bundle_errors": bundle["errors"],
            "fresh_chain_valid": chain["valid"],
            "fresh_events": len(fresh.events),
            "fresh_violations": len(fresh.report["violations"]),
            "variant": report["variant"],
        }
    finally:
        if not keep_workspace:
            shutil.rmtree(fresh.workspace, ignore_errors=True)
