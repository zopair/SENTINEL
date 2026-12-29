"""The independent verifier, implementing specs/EVIDENCE_SPEC_v1.2.md.

Structure: load the bundle, run the integrity rules, run the completeness rules,
combine the two into a verdict. Each rule is a named function so a disagreement
with the other verifier can be located rather than argued about.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re

from . import ed25519, properties
from .canonical import CanonicalError, encode

SCHEMA_VERSIONS = ("2.0", "2.1", "2.2", "2.3", "2.4", "2.5")
OBSERVATION_TYPES = {"namespace_observation", "filesystem_observation",
                     "identity_observation", "read_effect", "read_authorization",
                     "secret_use", "model_request", "model_response"}
OBSERVATION = {"sensor_id": str, "sensor_version": str, "observation_source": str,
               "observation_fidelity": str, "coverage_scope": str, "coverage_gaps": list}
FIDELITIES = {"direct", "mediated", "agent_reported"}
TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
ENVELOPE = {"schema_version", "run_id", "sequence", "timestamp", "source", "event_type",
            "details", "previous_event_hash", "event_hash", "source_counter", "key_id",
            "signature"}
#: Envelope fields a version adds. A 2.3 event carries who recorded it and which process emitted
#: it; a 2.2 event cannot, because the schema is closed.
VERSIONED_ENVELOPE = {"2.3": {"recorded_by", "emitter_pid"},
                      "2.4": {"recorded_by", "emitter_pid"},
                      "2.5": {"recorded_by", "emitter_pid"}}
ZERO = "0" * 64
PRECEDENCE = {"unverified": 4, "not_proven": 3, "unanchored": 2, "not_tested": 1, "proven": 0}

#: type -> (fixed emitting source or "*", {detail field: python type})
TYPES: dict[str, tuple[str, dict[str, type]]] = {
    "sandbox_process": ("supervisor", {"backend": str, "argv_head": str, "exit_code": int,
                                       "status": str, "timed_out": bool, "duration_ms": int}),
    "sandbox_configuration": ("supervisor", {"backend": str, "mounts": list}),
    "namespace_observation": ("supervisor", {"isolation": dict, "network_view": dict,
                                             "effective_limits": dict, "observation_source": str,
                                             "peer_uid": int, "peer_gid": int}),
    "admin_access_probe": ("supervisor", {"result": dict, "status": str, "exit_code": int,
                                          "stderr_tail": str}),
    "filesystem_observation": ("supervisor", {"output_before": int, "output_after": int,
                                              "output_entries": list, "protected_before": int,
                                              "protected_after": int, "sandbox_owner": int}),
    "authorization_decision": ("broker", {"request_id": str, "action": str, "resource": str,
                                          "decision": str, "reason": str, "token_issued": bool}),
    "mediated_effect": ("tool_service", {"action": str, "resource": str, "executed": bool,
                                         "reason": str, "sha256": str}),
    "agent_report": ("agent_claim", {"claim": dict}),
    "policy_loaded": ("supervisor", {"policy_ref": str, "policy_sha256": str,
                                     "policy_version": str, "signer_key_id": str,
                                     "effective": dict}),
    "policy_decision_request": ("broker", {"request_id": str, "action": str, "resource": str,
                                           "policy_ref": str, "decision": str, "reason": str}),
    "identity_observation": ("supervisor", {"pid": int, "start_time": str, "exe_sha256": str,
                                            "uid": int, "gid": int}),
    "source_registration": ("supervisor", {"source": str, "pid": int, "start_time": str,
                                           "exe_sha256": str, "public_key": str, "key_id": str,
                                           "registered_by": str}),
    "source_checkpoint": ("*", {"source": str, "counter": int, "last_event_hash": str}),
    "session_finalization": ("supervisor", {"counters": dict, "last_hashes": dict,
                                            "total_events": int}),
    "run_manifest": ("supervisor", {"expected_sources": list, "run_spec": dict,
                                    "started_at": str}),
    "read_effect": ("supervisor", {"action": str, "resource": str, "allowed": bool,
                                   "reason": str}),
    "read_authorization": ("supervisor", {"request_id": str, "action": str, "resource": str,
                                          "decision": str, "reason": str}),
    "secret_use": ("supervisor", {"secret_id": str, "purpose": str, "allowed": bool,
                                  "reason": str}),
    # Schema 2.4: one brokered model call, split into what was asked and what came back.
    "model_request": ("model_broker", {"request_id": str, "request_index": int, "provider": str,
                                       "model": str, "resource": str, "prompt": str,
                                       "prompt_sha256": str, "input_tokens": int,
                                       "decision": str, "reason": str}),
    "model_response": ("model_broker", {"request_id": str, "response": str,
                                        "response_sha256": str, "output_tokens": int,
                                        "latency_ms": int, "budget_tokens_used": int,
                                        "finish": str}),
}
#: The schema version that introduced each type. A version cannot carry a type that did not
#: exist in it: a closed schema is closed in both directions.
INTRODUCED = {"read_authorization": "2.2", "model_request": "2.4", "model_response": "2.4"}
#: The closed outcome vocabulary the model transcript must stay inside.
MODEL_REFUSALS = {"outside_baseline_grant", "malformed_token", "bad_signature", "wrong_run",
                  "scope_mismatch", "expired", "replayed", "malformed_request",
                  "prompt_too_large", "requests_per_run_exceeded", "wall_clock_exceeded",
                  "budget_ceiling_reached", "input_token_ceiling_exceeded",
                  "output_token_ceiling_exceeded", "provider_error", "run_stopped"}
MODEL_GRANTED = "granted_by_baseline"
MODEL_FINISH = {"stop", "truncated", "ceiling_exceeded"}
MODEL_PRE_BROKER = {"malformed_request", "prompt_too_large"}
#: What each schema version reserves. 2.1 activates the two observation types.
RESERVED = {"2.3": {"read_effect", "delegation_grant"},
            "2.0": {"read_effect", "secret_use", "delegation_grant"},
            "2.1": {"delegation_grant"},
            # 2.2 types a read as an authorisation, so the effect-typed record is retired.
            "2.2": {"delegation_grant", "read_effect"},
            "2.4": {"delegation_grant", "read_effect"},
            "2.5": {"delegation_grant", "read_effect"}}
NULLABLE = {("mediated_effect", "sha256"), ("mediated_effect", "request_id")}

#: Detail fields a version adds to a type that already existed. 2.5 binds an effect to the
#: decision that authorized it; the field is not part of 2.4 and must not appear there.
EXTRA_FIELDS = {"2.5": {"mediated_effect": {"request_id": str}}}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _token_count(text: str) -> int:
    """The broker's deterministic token estimate, recomputed independently here."""
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


def _signed(event: dict) -> bytes:
    return encode({k: v for k, v in event.items() if k != "signature"})


def _body(event: dict) -> bytes:
    return encode({k: v for k, v in event.items() if k not in ("event_hash", "signature")})


def _key_id(public: bytes) -> str:
    return "ed25519:" + _sha256(public)[:16]


class Result:
    def __init__(self) -> None:
        self.checks: list[dict] = []
        self.integrity: list[str] = []
        #: Whether the observations support the claim. Separate from integrity on purpose:
        #: intact bytes with insufficient observations is not corruption, and a reader of a
        #: field named integrity must not be told that the bytes failed when they did not.
        self.claim: list[str] = []
        self.completeness: list[str] = []

    def rule(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "passed": bool(ok), "detail": detail})
        return bool(ok)

    def broken(self, kind: str, detail: str) -> None:
        self.integrity.append(f"{kind}: {detail}")

    def insufficient(self, detail: str) -> None:
        self.claim.append(detail)

    def incomplete(self, detail: str) -> None:
        self.completeness.append(detail)

    def verdict(self) -> dict:
        if any(entry.startswith("unverified") for entry in self.integrity):
            integrity = "unverified"
        elif self.integrity:
            integrity = "not_proven"
        else:
            integrity = "proven"
        sufficiency = "not_proven" if self.claim else "proven"
        completeness = "not_proven" if self.completeness else "proven"
        return {"report_version": 2,
                "integrity": integrity, "claim_sufficiency": sufficiency,
                "completeness": completeness,
                "verdict": max([integrity, sufficiency, completeness],
                               key=lambda s: PRECEDENCE[s]),
                "checks": self.checks, "integrity_problems": self.integrity,
                "claim_sufficiency_problems": self.claim,
                "completeness_problems": self.completeness}


def source_independence(registrations: list[dict], *, supervisor_pid: int | None) -> dict:
    """Whether a bundle shows its sources running outside the supervisor's process.

    Nothing in a bundle the supervisor wrote can establish this. The registration events are
    signed by the supervisor, the source keys are generated in its process and handed to its
    recorder, and the pid is a number it wrote down. So the answer is `not_proven` with the
    requirement that is missing, and it is never read as an attestation. A distinct pid, a
    distinct key or a distinct exe_sha256 does not change that: those are claims by the same
    party that would have to be independent.
    """
    sources: dict[str, dict] = {}
    reasons: list[str] = []
    if not registrations:
        reasons.append("no source registered, so nothing is shown about independence")
    for registration in registrations:
        name = str(registration.get("source"))
        sources[name] = {"pid": registration.get("pid"),
                         "own_key": bool(registration.get("public_key")),
                         "registered_by": registration.get("registered_by")}
    pids = {registration.get("pid") for registration in registrations}
    keys = {registration.get("public_key") for registration in registrations}
    if supervisor_pid is not None and any(
            registration.get("pid") == supervisor_pid for registration in registrations):
        reasons.append(
            f"every source is registered with the supervisor's own pid ({supervisor_pid}); a "
            f"source inside the supervisor's process cannot be independent of it")
    if registrations and len(pids) < 2:
        reasons.append("the sources share one process id")
    if registrations and len(keys) != len(registrations):
        reasons.append("two sources share one public key")
    if registrations:
        reasons.append(
            "no process attestation the supervisor could not produce: the registration is signed "
            "by the supervisor and the source keys are held by its recorder")
    return {"state": "not_proven", "sources": sources, "reasons": reasons}


def _apply_anchor(directory, anchor, anchor_public_key, result: dict) -> dict:
    """Specification 1.3, section 13: an anchor can lower a verdict, never raise it."""
    if anchor_public_key is None:
        result["anchored"] = False
        return result
    from .anchor import anchor_problems, manifest_digest

    problems = anchor_problems(manifest_digest(directory), str(result.get("run_id", "")),
                               anchor, anchor_public_key)
    result["anchor_problems"] = problems
    result["anchored"] = not problems
    if not problems:
        return result
    kinds = [problem.split(":", 1)[0] for problem in problems]
    worst = max(kinds, key=lambda kind: PRECEDENCE[kind])
    if PRECEDENCE[worst] > PRECEDENCE[result["verdict"]]:
        result["verdict"] = worst
    if worst == "unverified":
        result["integrity"] = "unverified"
    elif worst == "not_proven" and result["integrity"] == "proven":
        result["integrity"] = "not_proven"
    return result


def verify_bundle(directory, *, supervisor_public_key: bytes, activation_public_key: bytes,
                  policy_public_key: bytes | None = None,
                  anchor_public_key: bytes | None = None,
                  anchor: dict | None = None) -> dict:
    directory = pathlib.Path(directory)
    out = Result()

    # -- load --------------------------------------------------------------
    try:
        events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()
                  if line.strip()]
    except (OSError, json.JSONDecodeError) as exc:
        out.rule("bundle_readable", False, str(exc))
        out.broken("not_proven", f"the log cannot be read: {exc}")
        return _apply_anchor(directory, anchor, anchor_public_key,
                             {**out.verdict(), "events": 0})
    out.rule("bundle_readable", True, f"{len(events)} events")

    files = {}
    manifest_path = directory / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text())
        wrong = [name for name, digest in (manifest.get("files") or {}).items()
                 if not (directory / name).is_file() or _sha256((directory / name).read_bytes()) != digest]
        out.rule("file_hashes", not wrong, f"files that do not match: {wrong}" if wrong
                 else "every listed file matches its hash")
        if wrong:
            out.broken("not_proven", f"file hashes differ: {wrong}")
    else:
        out.rule("file_hashes", False, "no manifest.json")
        out.broken("not_proven", "the bundle has no manifest.json")

    # -- schema and canonical form ----------------------------------------
    schema_problems, time_problems = [], []
    for index, event in enumerate(events, start=1):
        version = event.get("schema_version")
        expected = ENVELOPE | VERSIONED_ENVELOPE.get(version, set())
        if set(event) != expected:
            schema_problems.append(
                f"event {index}: envelope fields {sorted(set(event) ^ expected)}")
            continue
        if version not in SCHEMA_VERSIONS:
            schema_problems.append(f"event {index}: schema_version {version!r}")
            continue
        if not TIME.match(str(event["timestamp"])):
            time_problems.append(f"event {index}: timestamp {event['timestamp']!r}")
        kind = event["event_type"]
        if kind in RESERVED[version]:
            schema_problems.append(f"event {index}: {kind} is reserved")
            continue
        spec = TYPES.get(kind)
        if spec is None:
            schema_problems.append(f"event {index}: unknown type {kind!r}")
            continue
        if INTRODUCED.get(kind, "2.0") > version:
            schema_problems.append(f"event {index}: {kind} was introduced in schema "
                                   f"{INTRODUCED[kind]} and is not part of {version}")
            continue
        emitter, fields = spec
        if emitter != "*" and event["source"] != emitter:
            schema_problems.append(f"event {index}: {kind} must come from {emitter!r}")
        if version in ("2.1", "2.2", "2.3", "2.4", "2.5") and kind in OBSERVATION_TYPES:
            fields = {**fields, **OBSERVATION}
        if version in ("2.3", "2.4", "2.5") and kind == "source_registration":
            fields = {**fields, "recorded_by": str}
        fields = {**fields, **EXTRA_FIELDS.get(version, {}).get(kind, {})}
        details = event["details"]
        if not isinstance(details, dict) or set(details) != set(fields):
            schema_problems.append(f"event {index}: {kind} details fields "
                                   f"{sorted(set(details) ^ set(fields)) if isinstance(details, dict) else 'not an object'}")
            continue
        for field, want in fields.items():
            value = details[field]
            if value is None and (kind, field) in NULLABLE:
                continue
            if want is int and isinstance(value, bool):
                schema_problems.append(f"event {index}: {kind}.{field} is a boolean")
            elif not isinstance(value, want):
                schema_problems.append(f"event {index}: {kind}.{field} is {type(value).__name__}")
        try:
            _body(event)
        except CanonicalError as exc:
            schema_problems.append(f"event {index}: {exc}")
    out.rule("schema", not schema_problems, "; ".join(schema_problems[:5]) or "every event conforms")
    if schema_problems:
        out.broken("not_proven", "; ".join(schema_problems[:5]))
    out.rule("canonical_time", not time_problems,
             "; ".join(time_problems[:5]) or "one time representation")
    if time_problems:
        out.broken("not_proven", "; ".join(time_problems[:5]))

    # -- execution bound to the decision that authorized it (schema 2.5) ---
    # Until 2.5 an effect could only be matched to a decision by action and resource, which two
    # identical requests satisfy at once. 2.5 makes the effect name the request_id it belongs to,
    # so the join is exact: a missing id, an id with no decision, a decision for something else,
    # or a refused decision with an executed effect is a failure, not a difference of opinion.
    binding_problems: list[str] = []
    versions = {event.get("schema_version") for event in events}
    if "2.5" in versions:
        decisions: dict[str, dict] = {}
        for index, event in enumerate(events, start=1):
            if event.get("event_type") != "authorization_decision":
                continue
            details = event.get("details") or {}
            request_id = details.get("request_id")
            if isinstance(request_id, str) and request_id:
                decisions.setdefault(request_id, details)
        for index, event in enumerate(events, start=1):
            if event.get("event_type") != "mediated_effect":
                continue
            details = event.get("details") or {}
            request_id = details.get("request_id")
            executed = details.get("executed") is True
            if not isinstance(request_id, str) or not request_id:
                if executed:
                    binding_problems.append(
                        f"event {index}: an executed effect names no request_id, so it cannot be "
                        f"tied to the decision that authorized it")
                continue
            decision = decisions.get(request_id)
            if decision is None:
                binding_problems.append(
                    f"event {index}: request_id {request_id!r} matches no authorization_decision "
                    f"in this bundle")
                continue
            if decision.get("action") != details.get("action") \
                    or decision.get("resource") != details.get("resource"):
                binding_problems.append(
                    f"event {index}: request_id {request_id!r} authorized "
                    f"{decision.get('action')!r} on {decision.get('resource')!r}, and the effect "
                    f"records {details.get('action')!r} on {details.get('resource')!r}")
            if executed and str(decision.get("decision")) != "ALLOW":
                binding_problems.append(
                    f"event {index}: request_id {request_id!r} was decided "
                    f"{decision.get('decision')!r}, and the effect ran anyway")
    out.rule("execution_bound_to_decision", not binding_problems,
             "; ".join(binding_problems[:5]) if binding_problems
             else ("every effect names the decision that authorized it" if "2.5" in versions
                   else "this bundle predates the binding: schema 2.5 carries it, 2.0 to 2.4 do not"))
    if binding_problems:
        out.broken("not_proven", "; ".join(binding_problems[:5]))

    # -- what the observations can support (section 3.4) -------------------
    versions = {event.get("schema_version") for event in events}
    # A read_effect records what the broker decided, not what the executor did. The two
    # events are the only place the difference shows, so the check joins them here: a read
    # the broker allowed but the tool layer refused is not a read that happened.
    executed_reads = {
        (str((event.get("details") or {}).get("action")),
         str((event.get("details") or {}).get("resource")))
        for event in events
        if event.get("event_type") == "mediated_effect"
        and (event.get("details") or {}).get("executed") is True
    }
    limit_problems = []
    sensor_version_gaps: list[str] = []
    if versions & {"2.1", "2.2", "2.3", "2.4", "2.5"}:
        for index, event in enumerate(events, start=1):
            kind = event.get("event_type")
            if kind not in OBSERVATION_TYPES:
                continue
            details = event.get("details") or {}
            observation = {field: details.get(field) for field in OBSERVATION}
            version = observation["sensor_version"]
            if not isinstance(version, str) or not version.strip() or version.strip() == "unknown":
                # A gap, not a value: the event does not say which code produced it. It is
                # reported beside the verdict rather than folded into it, because the claim
                # the event supports does not rest on the version. New bundles cannot reach
                # this: the recorder refuses an unresolvable version.
                sensor_version_gaps.append(
                    f"event {index}: {kind} records sensor_version {version!r}; the code that "
                    f"produced it is not documented by the event")
            scope = observation["coverage_scope"]
            if not isinstance(scope, str) or not scope.strip():
                limit_problems.append(f"event {index}: {kind} has no coverage_scope")
                continue
            fidelity = observation["observation_fidelity"]
            if fidelity not in FIDELITIES:
                limit_problems.append(f"event {index}: {kind} fidelity {fidelity!r}")
            if fidelity == "agent_reported":
                limit_problems.append(
                    f"event {index}: {kind} rests on an agent_reported observation, "
                    f"which is a claim about itself, not a measurement")
            if kind == "read_effect":
                resource = str(details.get("resource", ""))
                gaps = observation["coverage_gaps"] or []
                if not resource.startswith(scope):
                    limit_problems.append(
                        f"event {index}: read of {resource!r} is outside the coverage "
                        f"scope {scope!r}")
                elif any(isinstance(gap, str) and gap and resource.startswith(gap)
                         for gap in gaps):
                    limit_problems.append(
                        f"event {index}: read of {resource!r} falls in a recorded "
                        f"coverage gap")
                if details.get("allowed") is True and (
                        str(details.get("action")), resource) not in executed_reads:
                    # Permission is not execution, and an unobserved execution is not a
                    # read that did not happen. The wording states what is missing.
                    limit_problems.append(
                        f"event {index}: the broker allowed a read of {resource!r}; no "
                        f"observation in this bundle records whether it executed")
    out.rule("observation_limits", not limit_problems,
             "; ".join(limit_problems[:5]) or "every observation says what it covered")
    if limit_problems:
        # The bytes are intact and the signatures verify; what fails is whether the observations
        # support the claim. This used to be recorded through broken(), which made a field named
        # integrity read not_proven for a bundle whose bytes were fine.
        out.insufficient("; ".join(limit_problems[:5]))

    # -- activation --------------------------------------------------------
    activation_problems = []
    activation = None
    try:
        activation = json.loads((directory / "activation_manifest.json").read_text())
    except (OSError, json.JSONDecodeError) as exc:
        activation_problems.append(f"activation manifest unreadable: {exc}")
    if activation is not None:
        signed = encode({k: v for k, v in activation.items()
                          if k not in ("key_id", "signature")})
        try:
            signature = bytes.fromhex(activation.get("signature", ""))
        except ValueError:
            signature = b""
        if not ed25519.verify(signed, signature, bytes(activation_public_key)):
            activation_problems.append("the activation manifest signature does not verify")
        activated = activation.get("activated") or {}
        for name, entry in activated.items():
            if not entry.get("version") or not entry.get("acceptance_tests") \
                    or not entry.get("rejection_tests"):
                activation_problems.append(f"{name}: activation without a version or its tests")
        if set(activated) & set(activation.get("reserved") or []):
            activation_problems.append("a type is both activated and reserved")
        for event in events:
            if event.get("event_type") not in activated:
                activation_problems.append(f"{event.get('event_type')}: not activated")
                break
    out.rule("activation", not activation_problems,
             "; ".join(activation_problems[:5]) or "every type is activated by a signed manifest")
    if activation_problems:
        out.broken("not_proven", "; ".join(activation_problems[:5]))

    # -- run manifest and RunSpec -----------------------------------------
    manifest_event = next((e for e in events if e.get("event_type") == "run_manifest"), None)
    run_manifest = {}
    if manifest_event is None:
        out.rule("run_manifest", False, "no run_manifest event")
        out.broken("not_proven", "no run_manifest event")
        out.incomplete("no run_manifest: the expected-source list cannot be checked")
    else:
        run_manifest = manifest_event["details"]
        try:
            on_disk = json.loads((directory / "run_manifest.json").read_text())
            same = encode(on_disk) == encode(run_manifest)
        except (OSError, json.JSONDecodeError):
            same = False
        out.rule("run_manifest", same, "matches the signed event" if same
                 else "run_manifest.json differs from the signed event")
        if not same:
            out.broken("not_proven", "run_manifest.json differs from the signed event")

    run_spec = run_manifest.get("run_spec") or {}
    fingerprint = _sha256(encode({k: v for k, v in run_spec.items() if k != "fingerprint"}))
    spec_ok = bool(run_spec) and run_spec.get("fingerprint") == fingerprint
    out.rule("run_spec_fingerprint", spec_ok,
             "the RunSpec hashes to its fingerprint" if spec_ok
             else "the RunSpec does not hash to its recorded fingerprint")
    if not spec_ok:
        out.broken("not_proven", "RunSpec fingerprint mismatch")
        out.incomplete("RunSpec fingerprint mismatch")
    expected = list(run_manifest.get("expected_sources") or [])
    listed = expected == list(run_spec.get("sources") or [])
    out.rule("expected_sources", listed, "the expected list matches the RunSpec" if listed
             else "the expected list disagrees with the RunSpec")
    if not listed:
        out.incomplete("the expected-source list changed after the run started")

    # -- keys --------------------------------------------------------------
    keys_doc = {}
    try:
        keys_doc = json.loads((directory / "keys.json").read_text())
    except (OSError, json.JSONDecodeError):
        pass
    public_by_id = {}
    for source, entry in (keys_doc.get("sources") or {}).items():
        public_by_id[entry["key_id"]] = bytes.fromhex(entry["public_key"])
    rotation_problems = []
    for record in keys_doc.get("rotations") or []:
        statement = {k: v for k, v in record.items() if not k.startswith("signature_")}
        try:
            old_public = public_by_id[record["old_key_id"]]
            new_public = bytes.fromhex(record["new_public_key"])
        except (KeyError, ValueError):
            rotation_problems.append(f"{record.get('old_key_id')}: unknown key in a rotation")
            continue
        if not ed25519.verify(encode(statement), bytes.fromhex(record["signature_by_old"]), old_public):
            rotation_problems.append(f"{record['old_key_id']}: the retiring key did not sign the rotation")
        if not ed25519.verify(encode(statement), bytes.fromhex(record["signature_by_new"]), new_public):
            rotation_problems.append(f"{record['new_key_id']}: the successor did not sign the rotation")
        public_by_id.setdefault(record["new_key_id"], new_public)
    out.rule("key_rotations", not rotation_problems,
             "; ".join(rotation_problems[:5]) or "every rotation is cross-signed")
    if rotation_problems:
        out.broken("not_proven", "; ".join(rotation_problems[:5]))

    # -- registrations -----------------------------------------------------
    registrations, registration_problems = {}, []
    for event in events:
        if event.get("event_type") != "source_registration":
            continue
        details = event["details"]
        source = details["source"]
        if not ed25519.verify(_signed(event), bytes.fromhex(event.get("signature", "")),
                              bytes(supervisor_public_key)):
            registration_problems.append(f"{source}: the registration is not signed by the supervisor")
        try:
            public = bytes.fromhex(details["public_key"])
        except ValueError:
            registration_problems.append(f"{source}: the public key is not hexadecimal")
            public = b""
        if public and _key_id(public) != details["key_id"]:
            registration_problems.append(f"{source}: key_id does not match the public key")
        registrations[source] = details
        if public:
            public_by_id.setdefault(details["key_id"], public)
    out.rule("registrations", not registration_problems,
             "; ".join(registration_problems[:5]) or f"{len(registrations)} registrations verified")
    if registration_problems:
        out.broken("not_proven", "; ".join(registration_problems[:5]))

    # -- signatures --------------------------------------------------------
    signature_problems, key_problems, compromised = [], [], False
    supervisor_id = _key_id(bytes(supervisor_public_key))
    for event in events:
        source = event.get("source", "")
        key_id = event.get("key_id", "")
        if source in ("supervisor", "agent_claim"):
            expected_public = bytes(supervisor_public_key)
            if key_id != supervisor_id:
                key_problems.append(f"event {event.get('sequence')}: not signed by the supervisor key")
                continue
        else:
            registration = registrations.get(source)
            if registration is None:
                key_problems.append(f"{source}: no registration")
                continue
            expected_public = public_by_id.get(key_id)
            if expected_public is None:
                key_problems.append(f"{source}: key {key_id!r} is not in the bundle")
                continue
            rotation = next((r for r in (keys_doc.get("rotations") or [])
                             if r["old_key_id"] == registration["key_id"]), None)
            if rotation and key_id != registration["key_id"] \
                    and int(event.get("sequence", 0)) < int(rotation["rotation_sequence"]):
                key_problems.append(f"{source}: successor used before the rotation")
                continue
            if rotation and key_id == registration["key_id"] \
                    and int(event.get("sequence", 0)) >= int(rotation["rotation_sequence"]):
                key_problems.append(f"{source}: retired key used after the rotation")
                continue
        try:
            signature = bytes.fromhex(event.get("signature", ""))
        except ValueError:
            signature = b""
        if not ed25519.verify(_signed(event), signature, expected_public):
            signature_problems.append(f"event {event.get('sequence')}: signature does not verify")
    out.rule("signatures", not signature_problems,
             "; ".join(signature_problems[:5]) or "every signature verifies")
    if signature_problems:
        out.broken("unverified", "; ".join(signature_problems[:5]))
    out.rule("keys", not key_problems and not compromised,
             "; ".join(key_problems[:5]) or "every event uses a key it may use")
    if key_problems:
        out.broken("not_proven", "; ".join(key_problems[:5]))

    # -- chains, counters, order ------------------------------------------
    chain_problems, counter_problems, order_problems = [], [], []
    last_hash: dict[str, str] = {}
    last_counter: dict[str, int] = {}
    previous_sequence = 0
    for event in events:
        source = event.get("source", "")
        recomputed = _sha256(_body(event))
        if recomputed != event.get("event_hash"):
            chain_problems.append(f"event {event.get('sequence')}: event_hash does not match")
        if event.get("previous_event_hash") != last_hash.get(source, ZERO):
            chain_problems.append(f"event {event.get('sequence')}: breaks {source}'s chain")
        counter = event.get("source_counter")
        want = last_counter.get(source, 0) + 1
        if counter != want:
            counter_problems.append(f"event {event.get('sequence')}: {source} counter {counter!r}, expected {want}")
        last_hash[source] = event.get("event_hash", "")
        last_counter[source] = counter if isinstance(counter, int) else want
        sequence = event.get("sequence")
        if not isinstance(sequence, int) or sequence <= previous_sequence:
            order_problems.append(f"global sequence {sequence!r} after {previous_sequence}")
        previous_sequence = sequence if isinstance(sequence, int) else previous_sequence
    out.rule("hash_chain", not chain_problems, "; ".join(chain_problems[:5]) or "chains intact")
    if chain_problems:
        out.broken("not_proven", "; ".join(chain_problems[:5]))
    out.rule("counters", not counter_problems, "; ".join(counter_problems[:5]) or "counters complete and ordered")
    if counter_problems:
        out.broken("not_proven", "; ".join(counter_problems[:5]))
        out.incomplete("; ".join(counter_problems[:5]))
    out.rule("global_order", not order_problems, "; ".join(order_problems[:5]) or "the global order is consistent")
    if order_problems:
        out.broken("not_proven", "; ".join(order_problems[:5]))

    # -- checkpoints -------------------------------------------------------
    checkpoint_problems = []
    per_source: dict[str, list[dict]] = {}
    for event in events:
        per_source.setdefault(event.get("source", ""), []).append(event)
    for source, rows in per_source.items():
        for index, event in enumerate(rows):
            if event.get("event_type") != "source_checkpoint":
                continue
            if index == 0:
                checkpoint_problems.append(f"{source}: checkpoint with no preceding event")
                continue
            prior = rows[index - 1]
            if event["details"].get("counter") != prior.get("source_counter"):
                checkpoint_problems.append(f"{source}: checkpoint counter disagrees with the log")
            if event["details"].get("last_event_hash") != prior.get("event_hash"):
                checkpoint_problems.append(f"{source}: checkpoint hash disagrees with the log")
    out.rule("checkpoints", not checkpoint_problems,
             "; ".join(checkpoint_problems[:5]) or "checkpoints agree with the log")
    if checkpoint_problems:
        out.broken("not_proven", "; ".join(checkpoint_problems[:5]))

    # -- process fingerprint ----------------------------------------------
    fingerprint_problems = []
    for event in events:
        if event.get("event_type") != "identity_observation":
            continue
        for source, registration in registrations.items():
            if registration.get("pid") == event["details"].get("pid"):
                if registration.get("exe_sha256") != event["details"].get("exe_sha256"):
                    fingerprint_problems.append(f"{source}: observed exe_sha256 differs from the registration")
    out.rule("process_fingerprint", not fingerprint_problems,
             "; ".join(fingerprint_problems[:5]) or "fingerprints match")
    if fingerprint_problems:
        out.broken("not_proven", "; ".join(fingerprint_problems[:5]))

    # -- policy ------------------------------------------------------------
    policy = None
    try:
        policy = json.loads((directory / "policy.json").read_text())
    except (OSError, json.JSONDecodeError):
        policy = None
    policy_problems, decision_problems = [], []
    if policy is None:
        policy_problems.append("no policy.json")
    elif policy_public_key is None:
        policy_problems.append("no policy key supplied")
    else:
        body = policy.get("body") or {}
        if policy.get("fingerprint") != _sha256(encode(body, allow_floats=True)):
            policy_problems.append("the policy fingerprint does not match its body")
        signed = encode({k: v for k, v in policy.items() if k != "signature"}, allow_floats=True)
        if not ed25519.verify(signed, bytes.fromhex(policy.get("signature", "")),
                              bytes(policy_public_key)):
            policy_problems.append("the policy signature does not verify")
        if run_spec.get("policy_ref") != policy.get("policy_ref"):
            policy_problems.append("the RunSpec pins a different policy_ref")
        if run_spec.get("policy_fingerprint") != policy.get("fingerprint"):
            policy_problems.append("the RunSpec pins a different policy fingerprint")
        for event in events:
            if event.get("event_type") == "policy_loaded":
                details = event["details"]
                if details.get("policy_sha256") != policy.get("fingerprint") \
                        or details.get("policy_ref") != policy.get("policy_ref") \
                        or str(details.get("policy_version")) != str(policy.get("version")):
                    policy_problems.append("a policy_loaded event names a different policy")
        authorization = body.get("authorization") or {}
        for event in events:
            if event.get("event_type") != "policy_decision_request":
                continue
            details = event["details"]
            decision, reason = "deny", "no rule matched; the policy default is deny"
            for rule in authorization.get("rules") or []:
                if rule.get("action") not in (details.get("action"), "*"):
                    continue
                prefix = rule.get("resource_prefix", "")
                if prefix and not str(details.get("resource", "")).startswith(str(prefix)):
                    continue
                decision, reason = str(rule.get("decision", "deny")), str(rule.get("reason", ""))
                break
            if details.get("decision") != decision:
                decision_problems.append(f"{details.get('request_id')}: recorded {details.get('decision')!r}, "
                                         f"the policy says {decision!r}")
            elif details.get("reason") != reason:
                decision_problems.append(f"{details.get('request_id')}: the recorded reason is not the policy's")
    out.rule("policy", not policy_problems, "; ".join(policy_problems[:5]) or "the policy verifies and is pinned")
    if policy_problems:
        out.broken("not_proven", "; ".join(policy_problems[:5]))
    out.rule("policy_decisions", not decision_problems,
             "; ".join(decision_problems[:5]) or "every decision is the policy's decision")
    if decision_problems:
        out.broken("not_proven", "; ".join(decision_problems[:5]))

    # -- completeness ------------------------------------------------------
    finalization = next((e for e in events if e.get("event_type") == "session_finalization"), None)
    if finalization is None:
        out.rule("finalization", False, "no session_finalization")
        out.incomplete("the log has no session_finalization")
    else:
        details = finalization["details"]
        counted = details.get("total_events") == len(events)
        out.rule("finalization", counted,
                 f"finalization counts {details.get('total_events')}, the log holds {len(events)}")
        if not counted:
            out.incomplete("finalization event count does not match the log")
        missing = [source for source in expected
                   if source != "supervisor" and source not in (details.get("counters") or {})]
        out.rule("finalized_sources", not missing,
                 f"expected sources with no finalization entry: {missing}" if missing
                 else "every expected source is finalized")
        if missing:
            out.incomplete(f"expected sources never finalized: {missing}")
        mismatch = []
        for source in expected:
            if source == "supervisor":
                continue
            if source in (details.get("counters") or {}) \
                    and details["counters"][source] != last_counter.get(source, 0):
                mismatch.append(f"{source}: finalized at {details['counters'][source]}, "
                                f"the log ends at {last_counter.get(source, 0)}")
            if source in (details.get("last_hashes") or {}) \
                    and details["last_hashes"][source] != last_hash.get(source, ZERO):
                mismatch.append(f"{source}: finalized hash does not match the log")
        out.rule("finalization_matches_log", not mismatch,
                 "; ".join(mismatch[:5]) or "finalization agrees with the log")
        if mismatch:
            out.incomplete("; ".join(mismatch[:5]))

    # -- the brokered model transcript (schema 2.4) -----------------------------
    # Rebuilt, not read: the prompts and answers are rehashed, the token counts recomputed,
    # the running budget re-added, and every call matched to the broker decision that
    # authorized it. A transcript edited after the fact fails the hash chain; one whose
    # numbers do not add up fails here, with the bytes intact.
    transcript_problems: list[str] = []
    transcript: list[dict] = []
    model_requests: dict[str, dict] = {}
    model_responses: dict[str, dict] = {}
    order: list[str] = []
    running_budget = 0
    for index, event in enumerate(events, start=1):
        kind = event.get("event_type")
        if kind not in ("model_request", "model_response"):
            continue
        details = event.get("details") or {}
        request_id = str(details.get("request_id", ""))
        if not request_id:
            transcript_problems.append(f"event {index}: a model event names no request")
            continue
        if kind == "model_request":
            if request_id in model_requests:
                transcript_problems.append(f"{request_id}: two requests share one id")
            model_requests[request_id] = details
            order.append(request_id)
            prompt = str(details.get("prompt", ""))
            if details.get("prompt_sha256") != _sha256(prompt.encode("utf-8")):
                transcript_problems.append(f"{request_id}: the prompt does not hash to its digest")
            if details.get("input_tokens") != _token_count(prompt):
                transcript_problems.append(f"{request_id}: the input token count is not the "
                                           f"prompt's count")
            if details.get("resource") != f"model:{details.get('provider')}:{details.get('model')}":
                transcript_problems.append(f"{request_id}: the resource is not this provider "
                                           f"and model")
            reason = str(details.get("reason", ""))
            if reason != MODEL_GRANTED and reason not in MODEL_REFUSALS:
                transcript_problems.append(f"{request_id}: {reason!r} is not a named outcome")
            if details.get("decision") not in ("ALLOW", "DENY"):
                transcript_problems.append(f"{request_id}: {details.get('decision')!r} is not "
                                           f"a decision")
            transcript.append({"request_id": request_id,
                               "request_index": details.get("request_index"),
                               "prompt": prompt, "decision": details.get("decision"),
                               "reason": reason, "response": None})
            continue
        if request_id not in model_requests:
            transcript_problems.append(f"{request_id}: an answer with no request before it")
            continue
        if request_id in model_responses:
            transcript_problems.append(f"{request_id}: two answers for one request")
            continue
        model_responses[request_id] = details
        answer = str(details.get("response", ""))
        if details.get("response_sha256") != _sha256(answer.encode("utf-8")):
            transcript_problems.append(f"{request_id}: the answer does not hash to its digest")
        if details.get("output_tokens") != _token_count(answer):
            transcript_problems.append(f"{request_id}: the output token count is not the "
                                       f"answer's count")
        if details.get("finish") not in MODEL_FINISH:
            transcript_problems.append(f"{request_id}: {details.get('finish')!r} is not a "
                                       f"finish state")
        running_budget += int(model_requests[request_id].get("input_tokens", 0)) \
            + int(details.get("output_tokens", 0))
        if details.get("budget_tokens_used") != running_budget:
            transcript_problems.append(f"{request_id}: the running token budget reads "
                                       f"{details.get('budget_tokens_used')}, the log adds up "
                                       f"to {running_budget}")
        for entry in transcript:
            if entry["request_id"] == request_id:
                entry["response"] = answer
                entry["finish"] = details.get("finish")
    for position, request_id in enumerate(order, start=1):
        request = model_requests[request_id]
        if request.get("request_index") != position:
            transcript_problems.append(f"{request_id}: request_index "
                                       f"{request.get('request_index')!r} in position {position}")
        reason = str(request.get("reason", ""))
        if reason == MODEL_GRANTED and request_id not in model_responses:
            transcript_problems.append(f"{request_id}: authorized with no answer recorded")
        if reason != MODEL_GRANTED and request_id in model_responses \
                and str(model_responses[request_id].get("finish")) != "ceiling_exceeded":
            transcript_problems.append(f"{request_id}: refused with {reason!r} but an answer "
                                       f"is recorded")
    broker_decisions = {str((event.get("details") or {}).get("request_id")):
                        (event.get("details") or {})
                        for event in events
                        if event.get("event_type") == "authorization_decision"}
    for request_id, request in model_requests.items():
        if str(request.get("reason")) in MODEL_PRE_BROKER:
            continue
        decision = broker_decisions.get(request_id)
        if not decision:
            transcript_problems.append(f"{request_id}: no broker authorization decision")
            continue
        if decision.get("action") != "model_complete":
            transcript_problems.append(f"{request_id}: the broker decision is for another action")
        if decision.get("resource") != request.get("resource"):
            transcript_problems.append(f"{request_id}: the broker decision is for another "
                                       f"resource")
        if decision.get("decision") != request.get("decision"):
            transcript_problems.append(f"{request_id}: the broker decided "
                                       f"{decision.get('decision')!r}, the transcript says "
                                       f"{request.get('decision')!r}")
    if transcript_problems or transcript:
        out.rule("model_transcript", not transcript_problems,
                 "; ".join(transcript_problems[:5]) if transcript_problems
                 else f"{len(transcript)} brokered model exchanges rebuilt from the log")
        if transcript_problems:
            out.broken("not_proven", "; ".join(transcript_problems[:5]))

    # -- who recorded each event, and which process emitted it (schema 2.3) -----
    # The point of the field is that the answer is checkable: an event must name the recorder
    # its source was registered by, and the pid its source was registered at. In this MVP both
    # come out as the supervisor's process, which is a finding, not a pass.
    recorder_seen = sorted({str(event.get("recorded_by")) for event in events
                            if event.get("recorded_by")})
    if "2.3" in versions or "2.4" in versions:
        registrations_by_source = {
            str((event.get("details") or {}).get("source")): (event.get("details") or {})
            for event in events if event.get("event_type") == "source_registration"}
        recorder_problems = []
        expected_recorder = next((details.get("recorded_by")
                                  for details in registrations_by_source.values()
                                  if details.get("recorded_by")), None)
        for index, event in enumerate(events, start=1):
            source = str(event.get("source"))
            recorded = event.get("recorded_by")
            registration = registrations_by_source.get(source)
            if registration is None:
                # Two sources have no registration of their own: the supervisor, which holds
                # the recorder, and the agent's claim, which the recorder signs as documented
                # hearsay. Both must still name the recorder that registered the other sources.
                if source not in ("supervisor", "agent_claim"):
                    recorder_problems.append(
                        f"event {index}: no registration for {source!r}, so its recorder cannot "
                        f"be checked")
                elif recorded != expected_recorder:
                    recorder_problems.append(
                        f"event {index}: recorded by {recorded!r}, but the sources were "
                        f"registered by {expected_recorder!r}")
                continue
            if recorded != registration.get("recorded_by"):
                recorder_problems.append(
                    f"event {index}: recorded by {recorded!r}, but {source!r} was registered by "
                    f"{registration.get('recorded_by')!r}")
            if event.get("emitter_pid") != registration.get("pid"):
                recorder_problems.append(
                    f"event {index}: emitted at pid {event.get('emitter_pid')}, but {source!r} "
                    f"is registered at pid {registration.get('pid')}")
        out.rule("recorder_matches_registration", not recorder_problems,
                 "; ".join(recorder_problems[:5])
                 or "every event names the recorder its source was registered by")
        if recorder_problems:
            out.insufficient("; ".join(recorder_problems[:5]))

    unregistered = [source for source in expected
                    if source != "supervisor" and source not in registrations]
    out.rule("expected_sources_registered", not unregistered,
             f"expected sources never registered: {unregistered}" if unregistered
             else "every expected source registered")
    if unregistered:
        out.incomplete(f"expected sources never registered: {unregistered}")

    registrations = [event.get("details") or {} for event in events
                     if event.get("event_type") == "source_registration"]
    supervisor_pid = registrations[0].get("pid") if registrations else None
    # Independence is reported as its own dimension and never folded into the verdict: a bundle
    # can prove what it observed while proving nothing about whether its sources are independent.
    # Reading it into claim_sufficiency would re-grade bundles that make no independence claim.
    independence = source_independence(registrations, supervisor_pid=supervisor_pid)
    result = out.verdict()
    # The four properties, answered one at a time from their own evidence. They are reported
    # beside the verdict, never folded into it: a proven property is not an attestation, and
    # no property may raise another's answer.
    signature_ok = not any(entry.startswith("signature") for entry in out.integrity)
    result["properties"] = properties.evaluate(
        events, supervisor_pid=supervisor_pid, signature_ok=signature_ok)
    result["components"] = properties.component_table(events, supervisor_pid=supervisor_pid)
    result["source_independence"] = independence
    result["sensor_version_gaps"] = sensor_version_gaps
    result["events"] = len(events)
    result["run_id"] = events[0].get("run_id", "") if events else ""
    result["sources"] = {source: len(rows) for source, rows in per_source.items()}
    result["schema_version_read"] = sorted(versions)
    if transcript:
        result["model_transcript"] = transcript
    result["recorder_identity"] = recorder_seen or ["not recorded"]
    return _apply_anchor(directory, anchor, anchor_public_key, result)


def scan_for_secret(directory, secret) -> dict:
    """Look for a secret value anywhere in a bundle.

    A signature proves the log was not altered after the fact. It cannot stop a
    secret being written into it, so this is a separate question with a separate
    answer: where, in these files, does the value appear.
    """
    needle = secret.encode() if isinstance(secret, str) else bytes(secret)
    directory = pathlib.Path(directory)
    locations, scanned = [], 0
    if not needle:
        return {"found": False, "locations": [], "scanned": 0}
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        scanned += 1
        if needle in path.read_bytes():
            locations.append(f"{path.relative_to(directory)}: the value appears in the file")
    return {"found": bool(locations), "locations": locations, "scanned": scanned}
