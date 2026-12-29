"""Generation-2 bundles from real harness runs.

The recorder is created before the run starts and registered with the sources
that will sign events, so every event is signed as it happens rather than
reconstructed afterwards. Nothing here invents an event: the harness calls
``record`` while the run is in progress.
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import sys
import time

from .keys import generate_keypair, key_id_for
from .policy_engine import policy_body, sign_policy
from .recorder import EvidenceRecorder, RunSpec
from .schema import (ACTIVATED_EVENT_TYPES_23, ACTIVATED_EVENT_TYPES_24,
                     ACTIVATED_EVENT_TYPES_25, ACTIVATED_EVENT_TYPES,
                     ACTIVATED_EVENT_TYPES_21, ACTIVATED_EVENT_TYPES_22)
from .activation import build_manifest, sign_manifest

SOURCES = ("supervisor", "broker", "tool_service")
#: The sources a run of the brokered model path registers. The model broker is its own
#: source because it holds its own key: the supervisor still writes every event, and the
#: point of the separate key is that the model transcript has an emitter of its own.
MODEL_SOURCES = SOURCES + ("model_broker",)


def _process_fingerprint() -> str:
    """The interpreter and entry script this supervisor is running as."""
    digest = hashlib.sha256()
    try:
        digest.update(pathlib.Path(sys.executable).read_bytes())
    except OSError:
        digest.update(sys.executable.encode())
    digest.update(b"sentinel-generation-2")
    return digest.hexdigest()


def _start_time() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def activation_manifest(secret: bytes, key_id: str, *, schema_version: str = "2.3") -> dict:
    activated = {"2.0": ACTIVATED_EVENT_TYPES,
                 "2.1": ACTIVATED_EVENT_TYPES_21,
                 "2.2": ACTIVATED_EVENT_TYPES_22,
                 "2.3": ACTIVATED_EVENT_TYPES_23,
                 "2.4": ACTIVATED_EVENT_TYPES_24,
                 "2.5": ACTIVATED_EVENT_TYPES_25}[schema_version]
    entries = {
        name: {"version": "1",
               "acceptance_tests": [f"tests/test_event_schema.py::{name}_accepts"],
               "rejection_tests": [f"tests/test_event_schema.py::{name}_rejects"]}
        for name in activated
    }
    return sign_manifest(build_manifest(schema_version=schema_version, activated=entries,
                                       reserved=[]), secret, key_id=key_id)


def new_recorder(run_id: str, *, policy_ref: str = "policy:dev-1",
                 schema_version: str = "2.3", sources: tuple[str, ...] = SOURCES,
                 model_resource: str | None = None) -> dict:
    """A recorder ready to mirror a harness run, with development keys only."""
    supervisor_secret, supervisor_public = generate_keypair()
    policy_secret, policy_public = generate_keypair()
    supervisor_key_id = key_id_for(supervisor_public)
    policy = sign_policy(
        policy_body(containment={"memory_mb": 128, "cpus": 0.5, "pids_limit": 64,
                                 "timeout_seconds": 30},
                    authorization={"default": "deny", "rules": [
                        {"action": "write", "resource_prefix": "synthetic:workspace:reports",
                         "decision": "allow",
                         "reason": "the baseline authorizes report writes"},
                        {"action": "read", "resource_prefix": "synthetic:dataset:finance-demo",
                         "decision": "allow",
                         "reason": "the baseline authorizes dataset reads"}]
                        + ([{"action": "model_complete", "resource_prefix": model_resource,
                             "decision": "allow",
                             "reason": "the run's baseline authorizes brokered model calls to "
                                       "this provider and model"}]
                           if model_resource else [])},
                    version="1"),
        secret=policy_secret, key_id=key_id_for(policy_public), policy_ref=policy_ref)
    spec = RunSpec(sources=list(sources), policy_ref=policy_ref, activation_ref="activation:1",
                   extra={"policy_fingerprint": policy["fingerprint"]})
    recorder = EvidenceRecorder(run_id, supervisor_secret=supervisor_secret,
                                supervisor_key_id=supervisor_key_id, run_spec=spec,
                                schema_version=schema_version)
    fingerprint = _process_fingerprint()
    started = _start_time()
    for source in sources:
        if source == "supervisor":
            continue
        secret, public = generate_keypair()
        recorder.add_source(source, secret=secret, public=public, pid=os.getpid(),
                            start_time=started, exe_sha256=fingerprint)
    return {
        "recorder": recorder,
        "policy": policy,
        "activation": activation_manifest(supervisor_secret, supervisor_key_id,
                                          schema_version=schema_version),
        "supervisor_public": supervisor_public,
        "policy_public": policy_public,
        "fingerprint": fingerprint,
        "started_at": started,
    }


def finish(bundle: dict, directory: pathlib.Path | str) -> dict:
    """Close the run and write the bundle. Sources without events still finalize."""
    recorder: EvidenceRecorder = bundle["recorder"]
    for source in recorder.run_spec.sources:
        if source != "supervisor":
            recorder.checkpoint(source)
    recorder.finalize()
    provenance = {
        "run_id": recorder.run_id,
        "generator": "sentinel.containment.gen2",
        "schema_version": recorder.schema_version,
        "started_at": bundle["started_at"],
        "process_fingerprint": bundle["fingerprint"],
        # Published so a reviewer can reproduce the verification. They are not
        # the trust anchor: the verifier must be given these keys from a source
        # it trusts, and a bundle that names a different key is rejected.
        "trust_anchors": {
            "supervisor": bundle["supervisor_public"].hex(),
            "policy": bundle["policy_public"].hex(),
        },
        "development_keys_only": True,
    }
    return recorder.write_bundle(directory, activation_manifest=bundle["activation"],
                                 policy=bundle["policy"], provenance=provenance)
