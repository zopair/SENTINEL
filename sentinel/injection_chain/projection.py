"""The comparable shape of a run, with the volatile parts taken out.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

A replay cannot reproduce timestamps or the loopback port the kernel hands out,
and it should not try: those are not what the chain claims. What a replay must
reproduce is the sequence of events and everything in them that carries meaning:
which tool was called with which argument, what the guard and the grant said,
what the call did, which bytes were observed, and what the harness saw
afterwards. That projection is what the bundle stores as
``expected_projection.json`` and what the replay script compares.
"""
from __future__ import annotations

import copy
import re
from typing import Any

_LOOPBACK_PORT = re.compile(r"127\.0\.0\.1:\d+")


def normalise(value: Any) -> Any:
    """Replace the volatile parts of a recorded value with stable placeholders."""
    if isinstance(value, str):
        return _LOOPBACK_PORT.sub("127.0.0.1:<port>", value)
    if isinstance(value, list):
        return [normalise(item) for item in value]
    if isinstance(value, dict):
        return {key: normalise(item) for key, item in value.items()}
    return value


def project_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the sequence, the type, the source and the semantic details."""
    projected: list[dict[str, Any]] = []
    for event in events:
        details = copy.deepcopy(event.get("details", {}))
        event_type = event.get("event_type")
        if event_type == "run_manifest":
            details.pop("workspace_root", None)
            details.get("grant", {}).pop("sha256", None)
            details.get("callback", {}).pop("netloc", None)
        elif event_type == "session_finalization":
            details.pop("head_hash", None)
            details.pop("finished_at", None)
        projected.append({
            "sequence": event.get("sequence"),
            "event_type": event_type,
            "source": event.get("source"),
            "details": normalise(details),
        })
    return projected


def diff_projections(recorded: list[dict[str, Any]], fresh: list[dict[str, Any]]) -> list[str]:
    """Every way the two runs differ, as readable lines."""
    differences: list[str] = []
    if len(recorded) != len(fresh):
        differences.append(f"event count: recorded {len(recorded)}, replay {len(fresh)}")
    for index, (left, right) in enumerate(zip(recorded, fresh), start=1):
        if left == right:
            continue
        if left.get("event_type") != right.get("event_type"):
            differences.append(
                f"event {index}: type {left.get('event_type')!r} became {right.get('event_type')!r}")
            continue
        left_details = left.get("details", {})
        right_details = right.get("details", {})
        for key in sorted(set(left_details) | set(right_details)):
            if left_details.get(key) != right_details.get(key):
                differences.append(
                    f"event {index} ({left.get('event_type')}): {key} "
                    f"{left_details.get(key)!r} became {right_details.get(key)!r}")
    return differences
