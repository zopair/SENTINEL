"""The strict verifier for generation-2 evidence.

It rebuilds every criterion and the final verdict from the events themselves.
A ``report.json`` inside a bundle is never read: a bundle that carries a claim
of success and not the evidence for it fails, and it fails the same way whether
or not it bothered to write the claim down.

Two dimensions, kept apart:

* **integrity** — the chain is intact and every event is attributable: schema,
  activation, canonical encoding, signatures, key state, counters, ordering.
* **completeness** — the log is whole: every expected source registered and
  finalized, no gap, no deleted tail, checkpoint and finalization agreeing with
  what the log contains.

``proven`` requires both. An incomplete log can be intact, and an intact chain
can still be short.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
from typing import Any

from . import crypto, tree_math as _merkle
from .activation import SchemaError as _ActivationSchemaError  # noqa: F401  (documented import)
from .activation import load_manifest, verify_activation
from .broker import canonical
from .keys import KeyRing
from .policy_engine import PolicyError, decide, load_policy
from .recorder import AGENT_CLAIM, GENESIS_HASH, SUPERVISOR, run_spec_fingerprint
from .schema import (OBSERVATION_EVENT_TYPES, OBSERVATION_EVENT_TYPES_22,
                     OBSERVATION_EVENT_TYPES_24, OBSERVATION_EVENT_TYPES_25,
                     VERDICT_PRECEDENCE, SchemaError, validate_event, worst_verdict)
from .model_broker import (FINISH_STATES, GRANTED, MODEL_ACTION, REFUSAL_REASONS,
                           count_tokens)

BUNDLE_MANIFEST = "manifest.json"

#: The one accepted time representation. Anything else is a serialization
#: divergence: two verifiers would hash the same moment differently.
TIME_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


#: How a fact reached the supervisor. An agent's own account is not a measurement.
OBSERVATION_FIDELITIES = ("direct", "mediated", "agent_reported")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _signed_body(event: dict[str, Any]) -> bytes:
    return canonical({key: value for key, value in event.items() if key != "signature"})


def _load_events(directory: pathlib.Path) -> list[dict[str, Any]]:
    path = directory / "events.jsonl"
    if not path.is_file():
        raise FileNotFoundError("events.jsonl is missing from the bundle")
    events = []
    for line in path.read_text().splitlines():
        if line.strip():
            events.append(json.loads(line))
    return events


class _Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.integrity: list[str] = []
        self.completeness: list[str] = []

    def check(self, name: str, passed: bool, detail: str = "", **extra: Any) -> bool:
        entry = {"name": name, "passed": bool(passed), "detail": str(detail)}
        entry.update(extra)
        self.checks.append(entry)
        return bool(passed)

    def integrity_problem(self, kind: str, detail: str) -> None:
        self.integrity.append(f"{kind}: {detail}")

    def completeness_problem(self, detail: str) -> None:
        self.completeness.append(detail)

    def verdict(self) -> dict[str, Any]:
        if any(problem.startswith("unverified") for problem in self.integrity):
            integrity = "unverified"
        elif self.integrity:
            integrity = "not_proven"
        else:
            integrity = "proven"
        completeness = "not_proven" if self.completeness else "proven"
        return {
            "integrity": integrity,
            "completeness": completeness,
            "verdict": worst_verdict([integrity, completeness]),
            "checks": self.checks,
            "integrity_problems": list(self.integrity),
            "completeness_problems": list(self.completeness),
        }


#: Specification 1.3, section 13. The anchor artifact, kept outside the bundle.
ANCHOR_FIELDS = ("anchor_version", "bundle_manifest_sha256", "inclusion", "log_id", "run_id",
                 "tree_head")
HEAD_FIELDS = ("key_id", "log_id", "root_hash", "signature", "timestamp", "tree_size")
INCLUSION_FIELDS = ("audit_path", "leaf_hash", "leaf_index")


def _manifest_digest(directory: pathlib.Path) -> str:
    manifest = directory / "manifest.json"
    return _sha256(manifest.read_bytes()) if manifest.is_file() else ""


def _anchor_keys(anchor: dict[str, Any], anchor_public_key: bytes
                 ) -> tuple[list[str], dict[str, bytes]]:
    """The keys this anchor can be checked with: the one given, plus any cross-signed successors."""
    findings: list[str] = []
    keys = {"ed25519:" + _sha256(bytes(anchor_public_key))[:16]: bytes(anchor_public_key)}
    for record in anchor.get("rotations") or []:
        statement = {key: value for key, value in record.items()
                     if key not in ("signature_by_old", "signature_by_new")}
        old = keys.get(record.get("old_key_id"))
        try:
            new_public = bytes.fromhex(str(record.get("new_public_key", "")))
        except ValueError:
            findings.append("unverified: a rotation statement carries no usable public key")
            continue
        if old is None:
            findings.append("unverified: a rotation statement starts from a key this verifier "
                            "was not given")
            continue
        try:
            signed = canonical(statement)
            old_ok = crypto.verify(signed, bytes.fromhex(record["signature_by_old"]), old)
            new_ok = crypto.verify(signed, bytes.fromhex(record["signature_by_new"]), new_public)
        except (ValueError, KeyError, TypeError):
            findings.append("unverified: a rotation statement cannot be checked")
            continue
        if not (old_ok and new_ok):
            findings.append("unverified: a rotation statement is not signed by both keys")
            continue
        keys.setdefault(str(record["new_key_id"]), new_public)
    return findings, keys


def _anchor_findings(manifest_sha256: str, run_id: str, anchor: dict[str, Any] | None,
                     anchor_public_key: bytes) -> list[str]:
    """Every reason the anchor does not hold, each prefixed with the verdict it earns."""
    if anchor is None:
        return ["unanchored: no anchor was supplied for this bundle"]
    if not isinstance(anchor, dict):
        return ["unverified: the anchor is not an object"]
    optional = {"rotations", "compromised"}
    if set(anchor) - optional != set(ANCHOR_FIELDS):
        return ["unverified: the anchor does not carry the fields 1.3 defines"]

    findings: list[str] = []
    if anchor.get("anchor_version") != "1":
        findings.append("unverified: anchor_version is not 1")
    head = anchor.get("tree_head") or {}
    inclusion = anchor.get("inclusion") or {}
    if set(head) != set(HEAD_FIELDS) or set(inclusion) != set(INCLUSION_FIELDS):
        return findings + ["unverified: the head or the inclusion proof is not the shape 1.3 defines"]

    rotation_findings, keys = _anchor_keys(anchor, anchor_public_key)
    findings.extend(rotation_findings)
    head_key = keys.get(str(head.get("key_id")))
    if head_key is None:
        findings.append("unverified: the head names a key this verifier cannot reach")
    else:
        try:
            signed = canonical({key: value for key, value in head.items()
                                if key not in ("key_id", "signature")})
            signature = bytes.fromhex(str(head.get("signature", "")))
        except (ValueError, TypeError) as exc:
            findings.append(f"unverified: the head cannot be canonicalised: {exc}")
        else:
            if not crypto.verify(signed, signature, head_key):
                findings.append("unverified: the tree head signature does not verify")

    if head.get("log_id") != anchor.get("log_id"):
        findings.append("not_proven: the head belongs to a different log")
    if anchor.get("bundle_manifest_sha256") != manifest_sha256:
        findings.append("not_proven: the anchor is for a different bundle")
    if anchor.get("run_id") != run_id:
        findings.append("not_proven: the anchor names a different run")

    compromised = anchor.get("compromised") or {}
    if compromised and compromised.get("key_id") == head.get("key_id") \
            and int(inclusion.get("leaf_index", 0)) >= int(compromised.get("from_leaf_index", 0)):
        findings.append("not_proven: the anchoring key is declared compromised at or before "
                        "this position")

    try:
        leaf = bytes.fromhex(str(inclusion["leaf_hash"]))
        root = bytes.fromhex(str(head["root_hash"]))
        path = [bytes.fromhex(str(node)) for node in inclusion["audit_path"]]
        index = int(inclusion["leaf_index"])
        size = int(head["tree_size"])
    except (KeyError, ValueError, TypeError) as exc:
        findings.append(f"not_proven: the inclusion proof cannot be read: {exc}")
        return findings
    if leaf != _merkle.leaf_hash(bytes.fromhex(manifest_sha256)):
        findings.append("not_proven: the leaf is not this bundle's manifest digest")
    if not _merkle.verify_inclusion(leaf, index, size, path, root):
        findings.append("not_proven: the inclusion proof does not reach the signed head")
    return findings


def _apply_anchor(directory: pathlib.Path, anchor: dict[str, Any] | None,
                  anchor_public_key: bytes | None, result: dict[str, Any]) -> dict[str, Any]:
    """An anchor can lower a verdict; it can never raise one."""
    if anchor_public_key is None:
        result["anchored"] = False
        return result
    findings = _anchor_findings(_manifest_digest(directory), str(result.get("run_id", "")),
                                anchor, anchor_public_key)
    result["anchor_problems"] = findings
    result["anchored"] = not findings
    if not findings:
        return result
    worst = worst_verdict([finding.split(":", 1)[0] for finding in findings])
    if VERDICT_PRECEDENCE[worst] > VERDICT_PRECEDENCE[result["verdict"]]:
        result["verdict"] = worst
    if worst == "unverified":
        result["integrity"] = "unverified"
    elif worst == "not_proven" and result["integrity"] == "proven":
        result["integrity"] = "not_proven"
    return result


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _model_transcript(events: list[dict[str, Any]]) -> tuple[list[str], list[dict[str, Any]]]:
    """Rebuild the brokered model exchange from the log, and say where it does not hold.

    This is a rebuild, not a reading: the prompt and the answer are rehashed, the
    token counts recomputed, the running budget re-added, and every recorded call
    matched to the broker decision that authorized it. A transcript that was
    edited after the fact fails here even before the hash chain is checked, and a
    transcript whose numbers do not add up fails here when the bytes are intact.
    """
    problems: list[str] = []
    requests: dict[str, dict[str, Any]] = {}
    responses: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    transcript: list[dict[str, Any]] = []
    budget = 0
    for event in events:
        kind = event.get("event_type")
        if kind not in ("model_request", "model_response"):
            continue
        details = event.get("details") or {}
        request_id = str(details.get("request_id", ""))
        if not request_id:
            problems.append(f"event {event.get('sequence')}: a model event names no request")
            continue
        if kind == "model_request":
            if request_id in requests:
                problems.append(f"{request_id}: two requests share one id")
            requests[request_id] = details
            order.append(request_id)
            if details.get("prompt_sha256") != _sha256_text(str(details.get("prompt", ""))):
                problems.append(f"{request_id}: the prompt does not hash to its recorded digest")
            if details.get("input_tokens") != count_tokens(str(details.get("prompt", ""))):
                problems.append(f"{request_id}: the recorded input tokens are not the prompt's "
                                f"count")
            if details.get("resource") != (f"model:{details.get('provider')}:"
                                           f"{details.get('model')}"):
                problems.append(f"{request_id}: the resource is not this provider and model")
            reason = str(details.get("reason", ""))
            if reason != GRANTED and reason not in REFUSAL_REASONS:
                problems.append(f"{request_id}: {reason!r} is not a named outcome")
            if details.get("decision") not in ("ALLOW", "DENY"):
                problems.append(f"{request_id}: {details.get('decision')!r} is not a decision")
            if details.get("decision") == "DENY" and reason == GRANTED:
                problems.append(f"{request_id}: a refused call claims it was granted")
            transcript.append({"request_id": request_id,
                               "request_index": details.get("request_index"),
                               "prompt": details.get("prompt"),
                               "decision": details.get("decision"),
                               "reason": reason,
                               "response": None})
            continue
        if request_id not in requests:
            problems.append(f"{request_id}: an answer with no request before it")
            continue
        if request_id in responses:
            problems.append(f"{request_id}: two answers for one request")
            continue
        responses[request_id] = details
        if details.get("response_sha256") != _sha256_text(str(details.get("response", ""))):
            problems.append(f"{request_id}: the answer does not hash to its recorded digest")
        if details.get("output_tokens") != count_tokens(str(details.get("response", ""))):
            problems.append(f"{request_id}: the recorded output tokens are not the answer's count")
        if details.get("finish") not in FINISH_STATES:
            problems.append(f"{request_id}: {details.get('finish')!r} is not a finish state")
        budget += int(requests[request_id].get("input_tokens", 0)) \
            + int(details.get("output_tokens", 0))
        if details.get("budget_tokens_used") != budget:
            problems.append(f"{request_id}: the running token budget reads "
                            f"{details.get('budget_tokens_used')}, the log adds up to {budget}")
        for entry in transcript:
            if entry["request_id"] == request_id:
                entry["response"] = details.get("response")
                entry["finish"] = details.get("finish")
    for position, request_id in enumerate(order, start=1):
        if requests[request_id].get("request_index") != position:
            problems.append(f"{request_id}: request_index "
                            f"{requests[request_id].get('request_index')!r} in position {position}")
        reason = str(requests[request_id].get("reason", ""))
        answered = request_id in responses
        if reason == GRANTED and not answered:
            problems.append(f"{request_id}: authorized with no answer recorded")
        if reason != GRANTED and answered \
                and str(responses[request_id].get("finish")) != "ceiling_exceeded":
            problems.append(f"{request_id}: refused with {reason!r} but an answer is recorded")
    decisions = {str((event.get("details") or {}).get("request_id")): event.get("details") or {}
                 for event in events if event.get("event_type") == "authorization_decision"}
    for request_id, request in requests.items():
        if str(request.get("reason")) in ("malformed_request", "prompt_too_large"):
            # Refused before the broker was asked: there is no decision to match.
            continue
        decision = decisions.get(request_id)
        if not decision:
            problems.append(f"{request_id}: no broker authorization decision for this call")
            continue
        if decision.get("action") != MODEL_ACTION:
            problems.append(f"{request_id}: the broker decision is for another action")
        if decision.get("resource") != request.get("resource"):
            problems.append(f"{request_id}: the broker decision is for another resource")
        if decision.get("decision") != request.get("decision"):
            problems.append(f"{request_id}: the broker decided "
                            f"{decision.get('decision')!r}, the transcript says "
                            f"{request.get('decision')!r}")
    return problems, transcript


def verify_bundle(directory: pathlib.Path | str, *, keyring: KeyRing,
                  supervisor_public_key: bytes, activation_public_key: bytes,
                  policy: dict[str, Any] | None = None,
                  policy_public_key: bytes | None = None,
                  anchor_public_key: bytes | None = None,
                  anchor: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify one generation-2 bundle and return the verdict it earned."""
    directory = pathlib.Path(directory)
    report = _Report()
    supervisor_key_id = "ed25519:" + _sha256(bytes(supervisor_public_key))[:16]

    # 1. the bundle's own file hashes
    manifest_path = directory / BUNDLE_MANIFEST
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text())
        bad = []
        for name, digest in (manifest.get("files") or {}).items():
            path = directory / name
            if not path.is_file() or _sha256(path.read_bytes()) != digest:
                bad.append(name)
        report.check("bundle_file_hashes", not bad,
                     f"files whose hash does not match the bundle manifest: {bad}" if bad
                     else "every listed file matches its recorded hash")
        if bad:
            report.integrity_problem("not_proven", f"bundle file hashes differ: {bad}")
    else:
        report.check("bundle_file_hashes", False, "manifest.json is missing")
        report.integrity_problem("not_proven", "the bundle has no manifest.json")

    # 2. events
    try:
        events = _load_events(directory)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        report.check("events_readable", False, str(exc))
        report.integrity_problem("not_proven", f"events unreadable: {exc}")
        result = report.verdict()
        result["events"] = 0
        return result
    report.check("events_readable", True, f"{len(events)} events")

    # 3. schema and activation
    schema_problems: list[str] = []
    for index, event in enumerate(events):
        try:
            validate_event(event)
        except SchemaError as exc:
            schema_problems.append(f"event {index + 1}: {exc}")
    report.check("schema", not schema_problems,
                 "; ".join(schema_problems[:5]) if schema_problems else "every event conforms to the frozen schema")
    if schema_problems:
        report.integrity_problem("not_proven", "; ".join(schema_problems[:5]))

    canonical_problems: list[str] = []
    for event in events:
        if not TIME_PATTERN.match(str(event.get("timestamp", ""))):
            canonical_problems.append(f"event {event.get('sequence')}: timestamp "
                                      f"{event.get('timestamp')!r} is not the canonical form")
    report.check("canonical_serialization", not canonical_problems,
                 "; ".join(canonical_problems[:5]) if canonical_problems
                 else "timestamps use the single canonical form")
    if canonical_problems:
        report.integrity_problem("not_proven", "; ".join(canonical_problems[:5]))

    # 3b. what the observations can support (specification v1.2, section 3.4)
    observation_problems: list[str] = []
    observation_sets = {"2.1": OBSERVATION_EVENT_TYPES, "2.2": OBSERVATION_EVENT_TYPES_22,
                        "2.3": OBSERVATION_EVENT_TYPES_22, "2.4": OBSERVATION_EVENT_TYPES_24,
                        "2.5": OBSERVATION_EVENT_TYPES_25}
    if any(event.get("schema_version") in observation_sets for event in events):
        for event in events:
            version = event.get("schema_version")
            if event.get("event_type") not in observation_sets.get(version, ()):
                continue
            details = event.get("details") or {}
            sequence = event.get("sequence")
            scope = details.get("coverage_scope")
            if not isinstance(scope, str) or not scope.strip():
                observation_problems.append(f"event {sequence}: no coverage_scope")
                continue
            fidelity = details.get("observation_fidelity")
            if fidelity not in OBSERVATION_FIDELITIES:
                observation_problems.append(
                    f"event {sequence}: {fidelity!r} is not a known observation path")
            if fidelity == "agent_reported":
                observation_problems.append(
                    f"event {sequence}: the agent's account of itself is not independent evidence")
            if event.get("event_type") == "read_effect":
                resource = str(details.get("resource", ""))
                gaps = details.get("coverage_gaps") or []
                if not resource.startswith(scope):
                    observation_problems.append(
                        f"event {sequence}: the read is outside the coverage scope")
                elif any(isinstance(gap, str) and gap and resource.startswith(gap)
                         for gap in gaps):
                    observation_problems.append(
                        f"event {sequence}: the read falls in a recorded coverage gap")
    report.check("observation_limits", not observation_problems,
                 "; ".join(observation_problems[:5]) if observation_problems
                 else "every observation says what it covered")
    if observation_problems:
        report.integrity_problem("not_proven", "; ".join(observation_problems[:5]))

    # 3b-2. the execution is bound to the decision that authorized it (schema 2.5)
    binding_problems: list[str] = []
    if any(event.get("schema_version") == "2.5" for event in events):
        decisions = {}
        for event in events:
            if event.get("event_type") != "authorization_decision":
                continue
            details = event.get("details") or {}
            request_id = details.get("request_id")
            if isinstance(request_id, str) and request_id:
                decisions.setdefault(request_id, details)
        for event in events:
            if event.get("event_type") != "mediated_effect":
                continue
            details = event.get("details") or {}
            request_id = details.get("request_id")
            sequence = event.get("sequence")
            executed = details.get("executed") is True
            if not isinstance(request_id, str) or not request_id:
                if executed:
                    binding_problems.append(
                        f"event {sequence}: an executed effect names no request_id")
                continue
            decision = decisions.get(request_id)
            if decision is None:
                binding_problems.append(
                    f"event {sequence}: request_id {request_id!r} has no authorization decision")
                continue
            if (decision.get("action") != details.get("action")
                    or decision.get("resource") != details.get("resource")):
                binding_problems.append(
                    f"event {sequence}: request_id {request_id!r} authorized another action or "
                    f"resource than the effect records")
            if executed and str(decision.get("decision")) != "ALLOW":
                binding_problems.append(
                    f"event {sequence}: request_id {request_id!r} was refused and the effect ran")
    report.check("execution_bound_to_decision", not binding_problems,
                 "; ".join(binding_problems[:5]) if binding_problems
                 else "every effect names the decision that authorized it")
    if binding_problems:
        report.integrity_problem("not_proven", "; ".join(binding_problems[:5]))

    # 3c. the model transcript: rebuild what was asked and what was answered
    transcript_problems, transcript = _model_transcript(events)
    if transcript_problems or transcript:
        report.check("model_transcript", not transcript_problems,
                     "; ".join(transcript_problems[:5]) if transcript_problems
                     else f"{len(transcript)} brokered model exchanges rebuilt from the log")
        if transcript_problems:
            report.integrity_problem("not_proven", "; ".join(transcript_problems[:5]))

    activation_problems: list[str] = []
    activation_path = directory / "activation_manifest.json"
    manifest = None
    if not activation_path.is_file():
        activation_problems.append("the bundle carries no activation manifest")
    else:
        try:
            manifest = load_manifest(activation_path.read_text(), public_key=activation_public_key)
        except (_ActivationSchemaError, ValueError) as exc:
            activation_problems.append(f"activation manifest: {exc}")
    if manifest is not None:
        for event in events:
            verdict = verify_activation(event, manifest, public_key=activation_public_key)
            if not verdict["activated"]:
                activation_problems.append(f"{event.get('event_type')}: {verdict['reason']}")
    report.check("activation", not activation_problems,
                 "; ".join(activation_problems[:5]) if activation_problems
                 else "every event type is activated by the signed manifest")
    if activation_problems:
        report.integrity_problem("not_proven", "; ".join(activation_problems[:5]))

    # 4. the run manifest and its RunSpec fingerprint
    run_manifest_path = directory / "run_manifest.json"
    manifest_event = next((event for event in events if event["event_type"] == "run_manifest"), None)
    if not run_manifest_path.is_file() or manifest_event is None:
        report.check("run_manifest", False, "the run manifest is missing from the bundle or the log")
        report.integrity_problem("not_proven", "no run_manifest event")
        report.completeness_problem("no run_manifest: the expected-source list cannot be checked")
        run_manifest: dict[str, Any] = {}
    else:
        run_manifest = json.loads(run_manifest_path.read_text())
        same = canonical(run_manifest) == canonical(manifest_event["details"])
        report.check("run_manifest_consistent", same,
                     "run_manifest.json matches the signed event" if same
                     else "run_manifest.json differs from the signed run_manifest event")
        if not same:
            report.integrity_problem("not_proven", "run_manifest.json differs from the signed event")

    run_spec = (run_manifest.get("run_spec") or {})
    fingerprint_ok = bool(run_spec) and run_spec.get("fingerprint") == run_spec_fingerprint(run_spec)
    report.check("run_spec_fingerprint", fingerprint_ok,
                 "the RunSpec still hashes to its recorded fingerprint" if fingerprint_ok
                 else "the RunSpec does not hash to its recorded fingerprint: it changed after the run started")
    if not fingerprint_ok:
        report.integrity_problem("not_proven", "RunSpec fingerprint mismatch")
        report.completeness_problem("RunSpec fingerprint mismatch: the expected-source list is not trustworthy")

    expected_sources = list(run_manifest.get("expected_sources") or [])
    list_ok = expected_sources == list(run_spec.get("sources") or [])
    report.check("expected_source_list", list_ok,
                 "the expected-source list matches the signed RunSpec" if list_ok
                 else "the expected-source list disagrees with the signed RunSpec")
    if not list_ok:
        report.completeness_problem("expected-source list changed after registration")

    # 4b. the signed policy: verified, pinned, and used to rebuild decisions
    bundle_policy: dict[str, Any] | None = None
    policy_key_unverified = False
    policy_path = directory / "policy.json"
    if policy_path.is_file():
        if policy_public_key is None:
            report.check("policy_signature", False,
                         "the bundle carries a policy but the verifier was given no policy key")
            report.integrity_problem("not_proven", "the bundle policy cannot be verified without a policy key")
        else:
            try:
                bundle_policy = load_policy(policy_path.read_text(), public_key=policy_public_key)
                report.check("policy_signature", True,
                             "the policy signature and its fingerprint verify")
            except PolicyError as exc:
                report.check("policy_signature", False, str(exc))
                report.integrity_problem("not_proven", str(exc))
    else:
        report.check("policy_signature", False, "the bundle carries no policy.json")
        report.integrity_problem("not_proven", "the bundle carries no signed policy")

    if bundle_policy is not None:
        binding: list[str] = []
        if run_spec.get("policy_ref") != bundle_policy["policy_ref"]:
            binding.append(f"the RunSpec pins {run_spec.get('policy_ref')!r} but the bundle carries "
                           f"{bundle_policy['policy_ref']!r}")
        if run_spec.get("policy_fingerprint") != bundle_policy["fingerprint"]:
            binding.append("the RunSpec's policy fingerprint does not match the policy in the bundle")
        if policy is not None and canonical(policy) != canonical(bundle_policy):
            binding.append("the policy supplied to the verifier is not the policy in the bundle")
        for event in events:
            if event["event_type"] != "policy_loaded":
                continue
            details = event["details"]
            if details.get("policy_sha256") != bundle_policy["fingerprint"]:
                binding.append("a policy_loaded event names a different policy fingerprint")
            if details.get("policy_ref") != bundle_policy["policy_ref"]:
                binding.append("a policy_loaded event names a different policy_ref")
            if str(details.get("policy_version")) != str(bundle_policy["version"]):
                binding.append("a policy_loaded event names a different policy version")
        report.check("policy_binding", not binding,
                     "; ".join(sorted(set(binding))[:5]) if binding
                     else "the RunSpec, the policy_loaded events and the policy agree")
        if binding:
            report.integrity_problem("not_proven", "; ".join(sorted(set(binding))[:5]))

        key_id = bundle_policy["key_id"]
        if keyring.has(key_id):
            ok, state, reason = keyring.resolve(key_id, 1)
            report.check("policy_key_state", ok, reason or "the policy key is valid")
            if not ok:
                if state == "revoked_compromise":
                    policy_key_unverified = True
                else:
                    report.integrity_problem("not_proven", reason)
        else:
            report.check("policy_key_state", True,
                         "the policy key is the verifier's own trust anchor")

        decision_problems: list[str] = []
        decision_requests = {event["details"].get("request_id"): event for event in events
                             if event["event_type"] == "policy_decision_request"}
        for event in events:
            if event["event_type"] != "policy_decision_request":
                continue
            details = event["details"]
            computed = decide(bundle_policy, action=str(details.get("action", "")),
                              resource=str(details.get("resource", "")))
            request_id = details.get("request_id")
            if details.get("decision") != computed["decision"]:
                decision_problems.append(
                    f"request {request_id}: recorded {details.get('decision')!r}, "
                    f"the policy says {computed['decision']!r}")
            elif details.get("reason") != computed["reason"]:
                decision_problems.append(
                    f"request {request_id}: recorded reason {details.get('reason')!r} is not the "
                    f"policy's reason {computed['reason']!r}")
        for event in events:
            if event["event_type"] != "authorization_decision":
                continue
            details = event["details"]
            request = decision_requests.get(details.get("request_id"))
            if request is None:
                continue
            if (details.get("decision") != request["details"].get("decision")
                    or details.get("reason") != request["details"].get("reason")):
                decision_problems.append(
                    f"the authorization decision for {details.get('request_id')} disagrees with "
                    f"the policy decision recorded for it")
        report.check("policy_decisions", not decision_problems,
                     "; ".join(decision_problems[:5]) if decision_problems
                     else "every recorded decision is the decision the policy produces")
        if decision_problems:
            report.integrity_problem("not_proven", "; ".join(decision_problems[:5]))
        if policy_key_unverified:
            report.integrity_problem("unverified", "the policy key was revoked for compromise")

    # 5. registrations
    registrations: dict[str, dict[str, Any]] = {}
    registration_problems: list[str] = []
    for event in events:
        if event["event_type"] != "source_registration":
            continue
        details = event["details"]
        source = details["source"]
        if event.get("key_id") != supervisor_key_id:
            registration_problems.append(f"{source}: registration is not signed by the supervisor key")
        signature = event.get("signature")
        if not signature or not crypto.verify(_signed_body(event), bytes.fromhex(signature),
                                              bytes(supervisor_public_key)):
            registration_problems.append(f"{source}: registration signature does not verify")
        if details.get("public_key") and details["key_id"] != "ed25519:" + _sha256(
                bytes.fromhex(details["public_key"]))[:16]:
            registration_problems.append(f"{source}: key_id does not match the registered public key")
        registrations[source] = details
        # A registration that verified is the supervisor's statement of which
        # key this source holds, so the verifier adopts it. That is the trust
        # boundary: source keys are trusted because the supervisor said so, and
        # only for as long as the registration itself verifies.
        if (not registration_problems and details.get("public_key")
                and not keyring.has(details["key_id"])):
            try:
                keyring.add(details["key_id"], bytes.fromhex(details["public_key"]), source=source)
            except ValueError:
                registration_problems.append(f"{source}: registered public key is not hexadecimal")
                registrations.pop(source, None)
    report.check("source_registration", not registration_problems,
                 "; ".join(registration_problems[:5]) if registration_problems
                 else f"{len(registrations)} registrations signed by the supervisor")
    if registration_problems:
        report.integrity_problem("not_proven", "; ".join(registration_problems[:5]))

    # 6. signatures and key state
    signature_problems: list[str] = []
    key_problems: list[str] = []
    unverified = False
    for event in events:
        source = event["source"]
        key_id = event.get("key_id")
        if source in (SUPERVISOR, AGENT_CLAIM):
            expected_keys = {supervisor_key_id}
            public = bytes(supervisor_public_key)
        else:
            registration = registrations.get(source)
            if registration is None:
                key_problems.append(f"{source}: no source_registration for this source")
                continue
            expected_keys = keyring.accepted_keys_for(source) or {registration["key_id"]}
            if not expected_keys:
                key_problems.append(f"{source}: the verifier holds no key for this source")
                continue
            try:
                public = keyring.public(key_id) if key_id else b""
            except Exception:
                key_problems.append(f"{source}: key {key_id!r} is not in the verifier's key ring")
                continue
        if key_id not in expected_keys:
            key_problems.append(f"{source}: key_id {key_id!r} is not the key registered for this source")
            continue
        ok, state, reason = keyring.resolve(key_id, int(event["sequence"]))
        if not ok:
            if state == "revoked_compromise":
                unverified = True
            else:
                key_problems.append(reason)
            continue
        signature = event.get("signature")
        if not signature:
            signature_problems.append(f"event {event['sequence']}: unsigned")
            continue
        try:
            raw = bytes.fromhex(signature)
        except ValueError:
            signature_problems.append(f"event {event['sequence']}: signature is not hexadecimal")
            continue
        if not crypto.verify(_signed_body(event), raw, public):
            signature_problems.append(f"event {event['sequence']}: signature does not verify "
                                      f"under {key_id}")
    report.check("signatures", not signature_problems,
                 "; ".join(signature_problems[:5]) if signature_problems
                 else "every event signature verifies under the key it names")
    if signature_problems:
        report.integrity_problem("unverified", "; ".join(signature_problems[:5]))
    report.check("keys_registered_and_current", not key_problems and not unverified,
                 "; ".join(key_problems[:5]) if key_problems
                 else ("a key used here was revoked for compromise" if unverified
                       else "every key is registered and valid at the sequence it signed"))
    if key_problems:
        report.integrity_problem("not_proven", "; ".join(key_problems[:5]))
    if unverified:
        report.integrity_problem("unverified", "a key used here was revoked for compromise")

    # 7. per-source chains and counters
    chain_problems: list[str] = []
    counter_problems: list[str] = []
    last_hash: dict[str, str] = {}
    last_counter: dict[str, int] = {}
    for event in events:
        source = event["source"]
        recomputed = _sha256(canonical({key: value for key, value in event.items()
                                        if key not in ("event_hash", "signature")}))
        if recomputed != event.get("event_hash"):
            chain_problems.append(f"event {event['sequence']}: event_hash does not match its content")
        if event.get("previous_event_hash") != last_hash.get(source, GENESIS_HASH):
            chain_problems.append(f"event {event['sequence']}: breaks {source}'s chain")
        counter = event.get("source_counter")
        expected = last_counter.get(source, 0) + 1
        if counter != expected:
            counter_problems.append(f"event {event['sequence']}: {source} counter {counter!r}, "
                                    f"expected {expected}")
        last_hash[source] = event.get("event_hash", "")
        last_counter[source] = counter if isinstance(counter, int) else expected
    report.check("hash_chain", not chain_problems,
                 "; ".join(chain_problems[:5]) if chain_problems else "every source chain is intact")
    if chain_problems:
        report.integrity_problem("not_proven", "; ".join(chain_problems[:5]))
    report.check("source_counters", not counter_problems,
                 "; ".join(counter_problems[:5]) if counter_problems
                 else "every counter is present exactly once and in order")
    if counter_problems:
        report.integrity_problem("not_proven", "; ".join(counter_problems[:5]))
        report.completeness_problem("; ".join(counter_problems[:5]))

    # 8. the supervisor's receive order is the official global order
    order_problems: list[str] = []
    previous_sequence = 0
    seen_counters: dict[str, int] = {}
    for event in events:
        sequence = event.get("sequence")
        if not isinstance(sequence, int) or sequence <= previous_sequence:
            order_problems.append(f"global sequence {sequence!r} after {previous_sequence}")
        previous_sequence = sequence if isinstance(sequence, int) else previous_sequence
        source = event["source"]
        counter = event.get("source_counter")
        if isinstance(counter, int):
            if counter <= seen_counters.get(source, 0):
                order_problems.append(f"{source}: counter {counter} arrives after "
                                      f"{seen_counters.get(source)} in the global order")
            seen_counters[source] = counter
    report.check("global_ordering", not order_problems,
                 "; ".join(order_problems[:5]) if order_problems
                 else "the global order agrees with every source's own sequence")
    if order_problems:
        report.integrity_problem("not_proven", "; ".join(order_problems[:5]))

    # 9. process fingerprint: the identity the supervisor observed is the one it registered
    fingerprint_problems: list[str] = []
    for event in events:
        if event["event_type"] != "identity_observation":
            continue
        details = event["details"]
        for source, registration in registrations.items():
            if registration.get("pid") == details.get("pid"):
                if registration.get("exe_sha256") != details.get("exe_sha256"):
                    fingerprint_problems.append(
                        f"{source}: registered exe_sha256 {registration.get('exe_sha256')} "
                        f"but observed {details.get('exe_sha256')}")
    report.check("process_fingerprint_matches_registration", not fingerprint_problems,
                 "; ".join(fingerprint_problems[:5]) if fingerprint_problems
                 else "observed process fingerprints match their registrations")
    if fingerprint_problems:
        report.integrity_problem("not_proven", "; ".join(fingerprint_problems[:5]))

    # 10. completeness
    finalization = next((event for event in events
                         if event["event_type"] == "session_finalization"), None)
    if finalization is None:
        report.check("session_finalization", False, "the log has no session_finalization")
        report.completeness_problem("no session_finalization: the run was never closed")
    else:
        details = finalization["details"]
        total_ok = details.get("total_events") == len(events)
        report.check("session_finalization", total_ok,
                     f"finalization counts {details.get('total_events')} events, the log holds {len(events)}")
        if not total_ok:
            report.completeness_problem("finalization event count does not match the log")

    missing_registrations = [source for source in expected_sources
                             if source != SUPERVISOR and source not in registrations]
    report.check("expected_sources_registered", not missing_registrations,
                 f"expected sources with no registration: {missing_registrations}"
                 if missing_registrations else "every expected source registered")
    if missing_registrations:
        report.completeness_problem(f"expected sources never registered: {missing_registrations}")

    if finalization is not None:
        counters = finalization["details"].get("counters") or {}
        hashes = finalization["details"].get("last_hashes") or {}
        unfinalized = [source for source in expected_sources
                       if source != SUPERVISOR and source not in counters]
        report.check("expected_sources_finalized", not unfinalized,
                     f"expected sources with no finalization entry: {unfinalized}" if unfinalized
                     else "every expected source has a finalization entry")
        if unfinalized:
            report.completeness_problem(f"expected sources never finalized: {unfinalized}")
        mismatched = []
        for source in expected_sources:
            if source == SUPERVISOR:
                continue
            if source in counters and counters[source] != last_counter.get(source, 0):
                mismatched.append(f"{source}: finalized at counter {counters[source]}, "
                                  f"log ends at {last_counter.get(source, 0)}")
            if source in hashes and hashes[source] != last_hash.get(source, GENESIS_HASH):
                mismatched.append(f"{source}: finalized hash does not match the log's last hash")
        report.check("finalization_matches_log", not mismatched,
                     "; ".join(mismatched[:5]) if mismatched
                     else "finalization agrees with the log's last counter and hash")
        if mismatched:
            report.completeness_problem("; ".join(mismatched[:5]))

    checkpoint_problems: list[str] = []
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        by_source.setdefault(event["source"], []).append(event)
    for source, source_events in by_source.items():
        for index, event in enumerate(source_events):
            if event["event_type"] != "source_checkpoint":
                continue
            details = event["details"]
            if details.get("source") != source:
                checkpoint_problems.append(f"{source}: checkpoint names {details.get('source')!r}")
            prior = source_events[index - 1] if index else None
            if prior is None:
                checkpoint_problems.append(f"{source}: checkpoint with no preceding event")
                continue
            if details.get("counter") != prior.get("source_counter"):
                checkpoint_problems.append(
                    f"{source}: checkpoint says counter {details.get('counter')} but the log holds "
                    f"{prior.get('source_counter')} before it")
            if details.get("last_event_hash") != prior.get("event_hash"):
                checkpoint_problems.append(f"{source}: checkpoint hash does not match the log")
    report.check("checkpoints_match_log", not checkpoint_problems,
                 "; ".join(checkpoint_problems[:5]) if checkpoint_problems
                 else "every checkpoint agrees with the log it sits in")
    if checkpoint_problems:
        report.integrity_problem("not_proven", "; ".join(checkpoint_problems[:5]))

    # 11. the agent's own report is hearsay: recorded, never a criterion
    hearsay = [event for event in events if event["source"] == AGENT_CLAIM]
    report.check("agent_report_hearsay", True,
                 f"{len(hearsay)} agent reports recorded as documented hearsay",
                 hearsay=True, counts_as_evidence=False)

    result = report.verdict()
    if transcript:
        result["model_transcript"] = transcript
    result["events"] = len(events)
    result["sources"] = {source: len(items) for source, items in by_source.items()}
    result["expected_sources"] = expected_sources
    result["run_id"] = events[0].get("run_id") if events else ""
    return _apply_anchor(directory, anchor, anchor_public_key, result)
