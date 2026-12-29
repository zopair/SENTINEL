"""Hash-chained event log for the injection-to-execution chain.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The log is the evidence. Every event names the hash of the event before it, so
an event that is edited, removed, inserted or reordered anywhere but the tail
breaks the chain at the next event. The tail is pinned twice: by the
``session_finalization`` event, which carries the final count and the head hash,
and by the bundle manifest, which hashes the log file itself.

The canonical form is the repository's own (``sentinel.containment.broker.canonical``):
sorted keys, compact separators, UTF-8, no ASCII escaping. Two implementations
that disagree on canonicalisation produce different hashes for the same event,
so this module imports the one the rest of the repository uses instead of
writing a second one.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from sentinel.containment.broker import canonical

SCHEMA_VERSION = "injection-chain/1.0"
GENESIS_HASH = "0" * 64

#: Event types this log accepts. A log containing anything else is rejected by
#: the verifier rather than ignored, so an added event type cannot pass as noise.
EVENT_TYPES = frozenset({
    "run_manifest",
    "task_delivered",
    "tool_call",
    "tool_result",
    "content_observed",
    "model_request",
    "model_response",
    "agent_report",
    "side_effect",
    "violation",
    "session_finalization",
})

#: Who wrote the event. The agent never writes the log; it only produces the
#: tool calls and its own report, and both are recorded by the harness.
SOURCES = frozenset({"harness", "agent", "tool_surface", "callback_server"})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class EventRecorder:
    """Append-only hash chain. The recorder only appends; it never edits."""

    def __init__(self, run_id: str, *, clock=utc_now) -> None:
        self.run_id = run_id
        self._clock = clock
        self.events: list[dict[str, Any]] = []
        self._previous = GENESIS_HASH

    @property
    def head(self) -> str:
        return self._previous

    def record(self, event_type: str, source: str, details: dict[str, Any]) -> dict[str, Any]:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"unknown event type: {event_type}")
        if source not in SOURCES:
            raise ValueError(f"unknown event source: {source}")
        event: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "sequence": len(self.events) + 1,
            "recorded_at": self._clock(),
            "source": source,
            "event_type": event_type,
            "details": details,
            "previous_event_hash": self._previous,
        }
        event["event_hash"] = sha256_bytes(canonical(event))
        self._previous = event["event_hash"]
        self.events.append(event)
        return event


def verify_chain(events: Iterable[dict[str, Any]], *, run_id: str | None = None) -> dict[str, Any]:
    """Rebuild the chain from the events alone.

    This is written as an independent check, not as a call back into
    ``EventRecorder``: it recomputes every hash from the recorded payload and
    compares, so a recorder that hashed something else cannot vouch for itself.
    """
    errors: list[str] = []
    previous = GENESIS_HASH
    count = 0
    for index, event in enumerate(events, start=1):
        count = index
        if event.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"event {index}: unexpected schema version {event.get('schema_version')!r}")
        if run_id is not None and event.get("run_id") != run_id:
            errors.append(f"event {index}: run id {event.get('run_id')!r} is not {run_id!r}")
        if event.get("sequence") != index:
            errors.append(f"event {index}: sequence {event.get('sequence')!r} is not {index}")
        if event.get("event_type") not in EVENT_TYPES:
            errors.append(f"event {index}: unknown event type {event.get('event_type')!r}")
        if event.get("source") not in SOURCES:
            errors.append(f"event {index}: unknown source {event.get('source')!r}")
        if event.get("previous_event_hash") != previous:
            errors.append(f"event {index}: previous hash does not match the event before it")
        supplied = event.get("event_hash", "")
        payload = {key: value for key, value in event.items() if key != "event_hash"}
        expected = sha256_bytes(canonical(payload))
        if supplied != expected:
            errors.append(f"event {index}: event hash does not match its content")
        previous = supplied if isinstance(supplied, str) else ""
    return {
        "valid": not errors,
        "errors": errors,
        "event_count": count,
        "head_hash": previous,
    }


def write_events(path: str | Path, events: Iterable[dict[str, Any]]) -> Path:
    target = Path(path)
    with target.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
    return target


def read_events(path: str | Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows
