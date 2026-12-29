"""Evidence recorder, generation 2: signed events, per-source chains, completeness.

The supervisor is still the only component that observes the run, and it still
writes every event itself. What changes in generation 2:

* every event is signed — by the source's own key for source events, by the
  supervisor's key for the events the supervisor emits;
* each source keeps its own counter and its own hash chain, so a gap in one
  source cannot be hidden by another source's traffic;
* the supervisor's receive order is the official global ``sequence``;
* the run starts with a ``run_manifest`` carrying the RunSpec fingerprint and
  the expected-source list, and ends with a ``session_finalization`` carrying
  each source's final counter and hash;
* sources emit ``source_checkpoint`` events, which is what makes a deleted tail
  visible: the checkpoint names a counter and a hash that the log must still
  contain.

Completeness is recorded, not asserted. The recorder writes what happened; the
verifier decides whether that is enough.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
import pathlib
from typing import Any

from . import crypto
from .broker import canonical
from .keys import key_id_for
#: Who wrote the event into the bundle. In this MVP it is always the supervisor's recorder, and
#: the point of recording it per event is that the claim is checkable instead of inferred.
RECORDER_IDENTITY = "supervisor:recorder"

from .schema import (EVENT_SCHEMA_VERSION, EVENT_SCHEMA_VERSION_21,
                     EVENT_SCHEMA_VERSION_22, EVENT_SCHEMA_VERSION_23,
                     EVENT_SCHEMA_VERSION_24, EVENT_SCHEMA_VERSION_25,
                     OBSERVATION_EVENT_TYPES,
                     OBSERVATION_EVENT_TYPES_22, OBSERVATION_EVENT_TYPES_24, SchemaError,
                     validate_event)

GENESIS_HASH = "0" * 64
SUPERVISOR = "supervisor"
AGENT_CLAIM = "agent_claim"
BUNDLE_MANIFEST = "manifest.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class RunSpec:
    """What the run promised to do, fixed before the run starts.

    The expected-source list lives here, and the fingerprint is what stops the
    list being edited after the run: the fingerprint is signed by the
    supervisor inside the ``run_manifest`` event, so a bundle whose RunSpec no
    longer hashes to it is rejected.
    """

    sources: list[str]
    policy_ref: str = ""
    activation_ref: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def body(self) -> dict[str, Any]:
        payload = {
            "sources": list(self.sources),
            "policy_ref": self.policy_ref,
            "activation_ref": self.activation_ref,
        }
        payload.update(self.extra)
        return payload

    def to_dict(self) -> dict[str, Any]:
        payload = self.body()
        payload["fingerprint"] = run_spec_fingerprint(payload)
        return payload


def run_spec_fingerprint(spec: dict[str, Any]) -> str:
    """The fingerprint of a RunSpec, ignoring the fingerprint field itself."""
    body = {key: value for key, value in spec.items() if key != "fingerprint"}
    return _sha256(canonical(body))


class EvidenceRecorder:
    """Writes a generation-2 evidence log."""

    def __init__(self, run_id: str, *, supervisor_secret: bytes, supervisor_key_id: str,
                 run_spec: RunSpec, started_at: str | None = None,
                 schema_version: str = EVENT_SCHEMA_VERSION) -> None:
        self.run_id = run_id
        self.schema_version = schema_version
        self.run_spec = run_spec
        self.started_at = started_at or _now()
        self.events: list[dict[str, Any]] = []
        self.run_manifest_details: dict[str, Any] = {}
        self._supervisor_secret = supervisor_secret
        self._supervisor_key_id = supervisor_key_id
        self._sequence = 0
        self._counters: dict[str, int] = {}
        self._last: dict[str, str] = {}
        self._sources: dict[str, dict[str, Any]] = {}
        self._key_ids: dict[str, str] = {}
        self._rotations: list[dict[str, Any]] = []
        self._registrations: dict[str, dict[str, Any]] = {}
        #: Optional independent recorder (B-06/B-07). When set, every event this recorder appends
        #: is also handed to it, which signs the digest in its own process. It is None by default:
        #: the bundle format and every published bundle stay exactly as they were.
        self.independent_mirror: Any = None

        self.run_manifest_details = {
            "expected_sources": list(run_spec.sources),
            "run_spec": run_spec.to_dict(),
            "started_at": self.started_at,
        }
        self._emit_supervisor("run_manifest", dict(self.run_manifest_details))

    # -- writing -----------------------------------------------------------

    def _append(self, *, source: str, event_type: str, details: dict[str, Any],
                secret: bytes, key_id: str) -> dict[str, Any]:
        self._sequence += 1
        counter = self._counters.get(source, 0) + 1
        body = {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "sequence": self._sequence,
            "timestamp": _now(),
            "source": source,
            "event_type": event_type,
            "details": details,
            "previous_event_hash": self._last.get(source, GENESIS_HASH),
            "source_counter": counter,
            "key_id": key_id,
        }
        if self.schema_version in (EVENT_SCHEMA_VERSION_23, EVENT_SCHEMA_VERSION_24,
                                   EVENT_SCHEMA_VERSION_25):
            # Who recorded it and which process emitted it, per event, so the verifier can tell
            # the observer from the observation source without reading this file.
            body["recorded_by"] = RECORDER_IDENTITY
            body["emitter_pid"] = os.getpid()
        validate_event({**body, "event_hash": GENESIS_HASH}, schema_version=self.schema_version)
        event_hash = _sha256(canonical(body))
        event = dict(body)
        event["event_hash"] = event_hash
        event["signature"] = crypto.sign(canonical(event), secret).hex()
        self.events.append(event)
        self._last[source] = event_hash
        self._counters[source] = counter
        if self.independent_mirror is not None:
            # Relayed, not observed: the mirror signs a digest it was handed, and says so.
            self.independent_mirror.submit(event, provenance="relayed")
        return event

    def _emit_supervisor(self, event_type: str, details: dict[str, Any]) -> dict[str, Any]:
        return self._append(source=SUPERVISOR, event_type=event_type, details=details,
                            secret=self._supervisor_secret, key_id=self._supervisor_key_id)

    def add_source(self, source: str, *, secret: bytes, public: bytes, pid: int,
                   start_time: str, exe_sha256: str) -> str:
        """Register a source: its key, and the process fingerprint it is bound to."""
        key_id = key_id_for(public)
        self._sources[source] = {"secret": secret, "public": public, "key_id": key_id,
                                 "pid": pid, "start_time": start_time,
                                 "exe_sha256": exe_sha256}
        self._key_ids[source] = key_id
        details = {
            "source": source,
            "pid": pid,
            "start_time": start_time,
            "exe_sha256": exe_sha256,
            "public_key": bytes(public).hex(),
            "key_id": key_id,
            "registered_by": SUPERVISOR,
        }
        if self.schema_version in (EVENT_SCHEMA_VERSION_23, EVENT_SCHEMA_VERSION_24,
                                   EVENT_SCHEMA_VERSION_25):
            details["recorded_by"] = RECORDER_IDENTITY
        self._registrations[source] = dict(details)
        self._emit_supervisor("source_registration", details)
        return key_id

    def rotate_source_key(self, source: str, *, secret: bytes, public: bytes) -> str:
        """Cross-sign a rotation: old key retires into the new key."""
        old = self._sources[source]
        new_id = key_id_for(public)
        statement = {
            "source": source,
            "old_key_id": old["key_id"],
            "new_key_id": new_id,
            "new_public_key": bytes(public).hex(),
            "rotation_sequence": self._sequence + 1,
        }
        record = dict(statement)
        record["signature_by_old"] = crypto.sign(canonical(statement), old["secret"]).hex()
        record["signature_by_new"] = crypto.sign(canonical(statement), secret).hex()
        self._rotations.append(record)
        self._sources[source] = {"secret": secret, "public": public, "key_id": new_id,
                                 "pid": old["pid"], "start_time": old["start_time"],
                                 "exe_sha256": old["exe_sha256"]}
        self._key_ids[source] = new_id
        return new_id

    def rotation_sequence(self, old_key_id: str) -> int:
        for record in self._rotations:
            if record["old_key_id"] == old_key_id:
                return int(record["rotation_sequence"])
        raise KeyError(f"no rotation recorded for {old_key_id!r}")

    def key_id_for_source(self, source: str) -> str:
        return self._key_ids[source]

    def record(self, source: str, event_type: str,
               observation: dict[str, Any] | None = None, **details: Any) -> dict[str, Any]:
        """Record one event. ``agent_claim`` is hearsay, signed by the supervisor.

        In schema 2.1 an observation event must say how it was made and what it
        covered: the ``observation`` block is merged into its details, and an
        observation event without one is refused here rather than at verification
        time, so the recorder cannot write a bundle it cannot justify.
        """
        observation_types = (OBSERVATION_EVENT_TYPES if self.schema_version == EVENT_SCHEMA_VERSION_21
                             else OBSERVATION_EVENT_TYPES_22
                             if self.schema_version in (EVENT_SCHEMA_VERSION_22,
                                                        EVENT_SCHEMA_VERSION_23)
                             else OBSERVATION_EVENT_TYPES_24
                             if self.schema_version in (EVENT_SCHEMA_VERSION_24,
                                                        EVENT_SCHEMA_VERSION_25)
                             else ())
        if event_type in observation_types:
            if not observation:
                raise SchemaError(f"{event_type} needs an observation block in schema "
                                  f"{self.schema_version}")
            version = observation.get("sensor_version")
            if not isinstance(version, str) or not version.strip() or version.strip() == "unknown":
                # A version that cannot identify the code is not a version. Refusing it here
                # is what stops a new bundle from making a claim it cannot support; the
                # published bundles that carry "unknown" are answered from their provenance
                # instead, and their bytes are not touched.
                raise SchemaError(
                    f"{event_type} needs a resolvable sensor_version, not {version!r}")
            details = {**observation, **details}
        elif observation:
            raise SchemaError("an observation block belongs only to an observation event")
        if source == AGENT_CLAIM:
            return self._append(source=AGENT_CLAIM, event_type=event_type, details=details,
                                secret=self._supervisor_secret, key_id=self._supervisor_key_id)
        if source == SUPERVISOR:
            return self._emit_supervisor(event_type, details)
        entry = self._sources.get(source)
        if entry is None:
            raise KeyError(f"source {source!r} is not registered")
        return self._append(source=source, event_type=event_type, details=details,
                            secret=entry["secret"], key_id=entry["key_id"])

    def checkpoint(self, source: str) -> dict[str, Any]:
        """A signed statement of where this source's chain stood."""
        entry = self._sources.get(source)
        if entry is None:
            raise KeyError(f"source {source!r} is not registered")
        details = {
            "source": source,
            "counter": self._counters.get(source, 0),
            "last_event_hash": self._last.get(source, GENESIS_HASH),
        }
        return self._append(source=source, event_type="source_checkpoint", details=details,
                            secret=entry["secret"], key_id=entry["key_id"])

    def finalize(self) -> dict[str, Any]:
        """Close the session: each expected source's final counter and hash."""
        sources = [name for name in self.run_spec.sources if name != SUPERVISOR]
        details = {
            "counters": {name: self._counters.get(name, 0) for name in sources},
            "last_hashes": {name: self._last.get(name, GENESIS_HASH) for name in sources},
            "total_events": len(self.events) + 1,
        }
        return self._emit_supervisor("session_finalization", details)

    # -- bundle ------------------------------------------------------------

    def write_bundle(self, directory: pathlib.Path | str, *, activation_manifest: dict[str, Any],
                     policy: dict[str, Any] | None = None,
                     provenance: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write the bundle and its file hashes. No private key ever lands here."""
        directory = pathlib.Path(directory)
        # A bundle carries observations about a sandbox, the policy it ran under and the peers that
        # connected. It is evidence for its owner, not public data: 0700 on the directory and 0600
        # on every file, so another user on the same machine cannot read a run.
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            directory.chmod(0o700)
        except OSError:
            pass
        (directory / "events.jsonl").write_text(
            "".join(json.dumps(event, sort_keys=True) + "\n" for event in self.events))
        (directory / "run_manifest.json").write_text(
            json.dumps(self.run_manifest_details, sort_keys=True, indent=2) + "\n")
        (directory / "activation_manifest.json").write_text(
            json.dumps(activation_manifest, sort_keys=True, indent=2) + "\n")
        if policy is not None:
            (directory / "policy.json").write_text(
                json.dumps(policy, sort_keys=True, indent=2) + "\n")
        (directory / "keys.json").write_text(json.dumps({
            "schema_version": EVENT_SCHEMA_VERSION,
            "rotations": self._rotations,
            "sources": {source: {"key_id": self._key_ids[source],
                                 "public_key": self._sources[source]["public"].hex(),
                                 "pid": self._sources[source]["pid"],
                                 "start_time": self._sources[source]["start_time"],
                                 "exe_sha256": self._sources[source]["exe_sha256"]}
                        for source in self._key_ids},
        }, sort_keys=True, indent=2) + "\n")
        provenance = provenance or {
            "run_id": self.run_id,
            "generated_at": _now(),
            "generator": "sentinel.containment.recorder",
            "schema_version": EVENT_SCHEMA_VERSION,
            "started_at": self.started_at,
        }
        (directory / "provenance.json").write_text(
            json.dumps(provenance, sort_keys=True, indent=2) + "\n")
        for path in sorted(directory.iterdir()):
            if path.is_file():
                try:
                    path.chmod(0o600)
                except OSError:
                    pass
        files = {path.name: _sha256(path.read_bytes())
                 for path in sorted(directory.iterdir())
                 if path.is_file() and path.name != BUNDLE_MANIFEST}
        manifest = {
            "run_id": self.run_id,
            "schema_version": EVENT_SCHEMA_VERSION,
            "files": files,
        }
        (directory / BUNDLE_MANIFEST).write_text(
            json.dumps(manifest, sort_keys=True, indent=2) + "\n")
        # The manifest is written last, so it is tightened here rather than in the loop above.
        for path in sorted(directory.iterdir()):
            if path.is_file():
                try:
                    path.chmod(0o600)
                except OSError:
                    pass
        return {"directory": str(directory), "files": files}
