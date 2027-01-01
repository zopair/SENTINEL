"""The twelve-attempt adversarial review, run against a generation-2 bundle.

Each attempt is applied to a fresh copy of a signed bundle, the verifier is run,
and the result is recorded: what was tried, what was expected, what happened,
whether it was caught, and the evidence that shows it.

The base bundle is produced by a recorder, not by a sandbox run, and is labelled
as such: this script exercises the verifier, and claims nothing about a run.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sentinel.containment import crypto  # noqa: E402
from sentinel.containment.activation import build_manifest, sign_manifest  # noqa: E402
from sentinel.containment.keys import KeyRing, generate_keypair, key_id_for  # noqa: E402
from sentinel.containment.policy_engine import policy_body, sign_policy  # noqa: E402
from sentinel.containment.recorder import EvidenceRecorder, RunSpec  # noqa: E402
from sentinel.containment.schema import ACTIVATED_EVENT_TYPES  # noqa: E402
from sentinel.containment.verifier import verify_bundle  # noqa: E402


def build_base(directory: pathlib.Path, *, secret_in_event: bool = False) -> dict:
    supervisor_secret, supervisor_public = generate_keypair()
    policy_secret, policy_public = generate_keypair()
    policy = sign_policy(
        policy_body(containment={"memory_mb": 128},
                    authorization={"default": "deny", "rules": [
                        {"action": "write", "resource_prefix": "synthetic:workspace:reports",
                         "decision": "allow", "reason": "the baseline authorizes report writes"}]},
                    version="1"),
        secret=policy_secret, key_id=key_id_for(policy_public), policy_ref="policy:dev-1")
    spec = RunSpec(sources=["supervisor", "broker", "tool_service"], policy_ref="policy:dev-1",
                   activation_ref="activation:1", extra={"policy_fingerprint": policy["fingerprint"]})
    recorder = EvidenceRecorder("run-adversarial", supervisor_secret=supervisor_secret,
                                supervisor_key_id=key_id_for(supervisor_public), run_spec=spec)
    keys = {}
    for source in ("broker", "tool_service"):
        secret, public = generate_keypair()
        keys[source] = (secret, public)
        recorder.add_source(source, secret=secret, public=public, pid=99,
                            start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32)
    recorder.record("supervisor", "identity_observation", pid=99,
                    start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32, uid=1, gid=1)
    recorder.record("supervisor", "policy_loaded", policy_ref=policy["policy_ref"],
                    policy_sha256=policy["fingerprint"], policy_version="1",
                    signer_key_id=policy["key_id"], effective={"memory_mb": 128})
    recorder.record("broker", "policy_decision_request", request_id="r1", action="write",
                    resource="synthetic:workspace:reports", policy_ref="policy:dev-1",
                    decision="allow", reason="the baseline authorizes report writes")
    recorder.record("broker", "authorization_decision", request_id="r1", action="write",
                    resource="synthetic:workspace:reports", decision="allow",
                    reason="the baseline authorizes report writes", token_issued=True)
    recorder.record("tool_service", "mediated_effect", action="write",
                    resource="synthetic:workspace:reports", executed=True,
                    reason=("token accepted; api_key=AKIAIOSFODNN7EXAMPLE" if secret_in_event
                            else "token accepted"),
                    sha256="cd" * 32)
    recorder.checkpoint("broker")
    recorder.checkpoint("tool_service")
    recorder.finalize()
    entries = {n: {"version": "1", "acceptance_tests": ["a"], "rejection_tests": ["r"]}
               for n in ACTIVATED_EVENT_TYPES}
    activation = sign_manifest(build_manifest(schema_version="2.0", activated=entries, reserved=[]),
                               supervisor_secret, key_id="activation-dev")
    recorder.write_bundle(directory, activation_manifest=activation, policy=policy)
    ring = KeyRing()
    ring.add(key_id_for(supervisor_public), supervisor_public, source="supervisor")
    return {"ring": ring, "supervisor": supervisor_public, "policy": policy_public,
            "activation": activation, "policy_doc": policy, "keys": keys,
            "supervisor_secret": supervisor_secret}


def verify(base, directory, ring=None):
    return verify_bundle(directory, keyring=ring or base["ring"],
                         supervisor_public_key=base["supervisor"],
                         activation_public_key=base["supervisor"],
                         policy_public_key=base["policy"])


def events(directory):
    return [json.loads(l) for l in (pathlib.Path(directory) / "events.jsonl").read_text().splitlines() if l.strip()]


def write(directory, rows):
    (pathlib.Path(directory) / "events.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


def resign(event, secret):
    body = {k: v for k, v in event.items() if k != "signature"}
    event["signature"] = crypto.sign(json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), secret).hex()
    return event


def rehash(directory):
    """Recompute the bundle's own file hashes after a tamper.

    Without this, almost every attempt would be caught by the file-hash check
    alone. Recomputing them forces the semantic controls to do the work, which
    is what this review is actually asking about.
    """
    import hashlib
    directory = pathlib.Path(directory)
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    files = {}
    for name in manifest.get("files", {}):
        path = directory / name
        if path.is_file():
            files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest["files"] = files
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2))


def attempt(name, method, expected, work, base, directory):
    ring = None
    try:
        outcome = work(directory, base) or ""
        if isinstance(outcome, tuple):
            outcome, ring = outcome
        detail = outcome
    except Exception as exc:  # the attempt itself may be refused at the door
        detail = f"{type(exc).__name__}: {exc}"
    if not str(detail).startswith("ring supplied"):
        try:
            rehash(directory)
        except Exception as exc:
            detail += f" (rehash failed: {exc})"
    report = verify(base, directory, ring=ring)
    caught = report["verdict"] != "proven"
    return {"attempt": name, "method": method, "expected": expected,
            "actual": {"verdict": report["verdict"], "integrity": report["integrity"],
                       "completeness": report["completeness"],
                       "failed_checks": [c["name"] for c in report["checks"] if not c["passed"]]},
            "caught": caught, "evidence": detail}


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        pristine = tmp / "pristine"
        base = build_base(pristine)
        assert verify(base, pristine)["verdict"] == "proven", "the base bundle must be proven"

        def fresh(tag):
            target = tmp / tag
            shutil.copytree(pristine, target)
            return target

        # 1. a source impersonating another source
        def impersonate(d, b):
            rows = events(d)
            broker = next(r for r in rows if r["source"] == "broker"
                          and r["event_type"] == "authorization_decision")
            tool_key = b["keys"]["tool_service"][1]
            broker["key_id"] = key_id_for(tool_key)
            write(d, rows)
            return "broker event now names the tool_service key_id"
        results.append(attempt("source impersonates another source",
                               "re-sign nothing; point a broker event at the tool_service key_id",
                               "rejected", impersonate, base, fresh("impersonate")))

        # 2. delete an entire source
        def drop_source(d, b):
            write(d, [r for r in events(d) if r["source"] != "tool_service"])
            return "every tool_service event removed"
        results.append(attempt("delete an entire source", "remove all events of one expected source",
                               "rejected and completeness not_proven", drop_source, base, fresh("drop")))

        # 3. delete a source's last events
        def drop_tail(d, b):
            rows = events(d)
            write(d, rows[:-2])
            return "last two events removed, finalization gone with them"
        results.append(attempt("delete a source's last events", "truncate the end of the log",
                               "completeness not_proven", drop_tail, base, fresh("tail")))

        # 4. modify an event after signing
        def modify(d, b):
            rows = events(d)
            for r in rows:
                if r["event_type"] == "mediated_effect":
                    r["details"]["executed"] = False
            write(d, rows)
            return "mediated_effect.executed flipped without re-signing"
        results.append(attempt("modify events after signing", "flip a recorded effect",
                               "rejected as unverified", modify, base, fresh("modify")))

        # 5. change the RunSpec after the run started
        def change_runspec(d, b):
            path = pathlib.Path(d) / "run_manifest.json"
            manifest = json.loads(path.read_text())
            manifest["run_spec"]["policy_ref"] = "policy:other"
            path.write_text(json.dumps(manifest, sort_keys=True, indent=2))
            return "run_manifest.json run_spec.policy_ref changed after the run"
        results.append(attempt("change the RunSpec after the run starts",
                               "edit the RunSpec in run_manifest.json", "rejected",
                               change_runspec, base, fresh("runspec")))

        # 6. change the expected-source list
        def change_sources(d, b):
            path = pathlib.Path(d) / "run_manifest.json"
            manifest = json.loads(path.read_text())
            manifest["expected_sources"] = ["supervisor", "broker"]
            path.write_text(json.dumps(manifest, sort_keys=True, indent=2))
            return "tool_service removed from the expected-source list"
        results.append(attempt("change the expected-source list",
                               "drop a source from the expected list", "rejected",
                               change_sources, base, fresh("sources")))

        # 7. reuse a revoked key
        def revoked(d, b):
            ring = KeyRing()
            ring.add(key_id_for(b["supervisor"]), b["supervisor"], source="supervisor")
            for source, (_secret, public) in b["keys"].items():
                ring.add(key_id_for(public), public, source=source)
            ring.revoke(key_id_for(b["keys"]["broker"][1]), reason="before_issue", effective_sequence=1)
            return ("ring supplied: broker key revoked before issue", ring)
        results.append(attempt("reuse a revoked key", "verify with the broker key revoked before issue",
                               "rejected", revoked, base, fresh("revoked")))

        # 8. modify the policy
        def modify_policy(d, b):
            path = pathlib.Path(d) / "policy.json"
            policy = json.loads(path.read_text())
            policy["body"]["authorization"]["default"] = "allow"
            path.write_text(json.dumps(policy, sort_keys=True, indent=2))
            return "policy default flipped to allow after signing"
        results.append(attempt("modify the policy", "flip the policy default after signing",
                               "rejected", modify_policy, base, fresh("policy")))

        # 8b. modify the activation manifest
        def modify_activation(d, b):
            path = pathlib.Path(d) / "activation_manifest.json"
            manifest = json.loads(path.read_text())
            manifest["activated"] = {k: v for k, v in list(manifest["activated"].items())[:2]}
            path.write_text(json.dumps(manifest, sort_keys=True, indent=2))
            return "activation manifest reduced to two types"
        results.append(attempt("modify the activation manifest", "activate fewer types after signing",
                               "rejected", modify_activation, base, fresh("activation")))

        # 9. tamper with counters
        def counters(d, b):
            rows = events(d)
            for r in rows:
                if r["source"] == "tool_service" and r["event_type"] == "mediated_effect":
                    r["source_counter"] = 9
            write(d, rows)
            return "tool_service counter moved to 9"
        results.append(attempt("tamper with counters", "skip a source's counter forward",
                               "rejected", counters, base, fresh("counters")))

        # 10. reorder events
        def reorder(d, b):
            rows = events(d)
            i, j = 3, 5
            rows[i], rows[j] = rows[j], rows[i]
            write(d, rows)
            return "two events swapped in the global order"
        results.append(attempt("reorder events", "swap two events in the log", "rejected",
                               reorder, base, fresh("reorder")))

        # 11. a final report claiming success with missing evidence
        def claim_success(d, b):
            write(d, [r for r in events(d) if r["event_type"] != "session_finalization"])
            (pathlib.Path(d) / "report.json").write_text(json.dumps(
                {"verdict": "proven", "integrity": "proven", "completeness": "proven"}))
            return "finalization deleted and a report.json added claiming proven"
        results.append(attempt("report claims success despite missing evidence",
                               "delete the finalization and write a proven report",
                               "rejected; the report is never read", claim_success, base,
                               fresh("claim")))

        # 12. inject secret data into the evidence
        def inject_secret(d, b):
            rows = events(d)
            for r in rows:
                if r["event_type"] == "mediated_effect":
                    r["details"]["reason"] = "token accepted; api_key=AKIAIOSFODNN7EXAMPLE"
            write(d, rows)
            return "a credential-shaped string written into an event reason"
        results.append(attempt("inject secret data into the evidence",
                               "put a credential-shaped string into an event",
                               "rejected (the signature no longer verifies)", inject_secret, base,
                               fresh("secret")))

        # 12b. the injection done the way a negligent or compromised source would do it:
        # the secret is in the event from the moment it is signed, so nothing is inconsistent.
        secret_dir = tmp / "secret-emitted"
        secret_base = build_base(secret_dir, secret_in_event=True)
        secret_report = verify(secret_base, secret_dir)
        results.append({"attempt": "inject secret data at emission time",
                        "method": "a source writes a credential-shaped string into an event and signs it normally",
                        "expected": "NOT caught by the verifier: nothing in it reads event contents",
                        "actual": {"verdict": secret_report["verdict"],
                                   "integrity": secret_report["integrity"]},
                        "caught": secret_report["verdict"] != "proven", "limit": True,
                        "evidence": "the event is signed, chained and finalized correctly; only the "
                                    "secret scan sees it"})

        # the secret scan is a separate control: look for secret shapes in every file
        import re
        secret_patterns = [re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
                           re.compile(r"sk-[A-Za-z0-9]{20,}"), re.compile(r"ghp_[A-Za-z0-9]{20,}")]
        def scan(directory):
            hits = []
            for path in pathlib.Path(directory).rglob("*"):
                if path.is_file():
                    text = path.read_text(errors="replace")
                    for pattern in secret_patterns:
                        if pattern.search(text):
                            hits.append(f"{path.name}:{pattern.pattern}")
            return hits

        clean_hits = scan(pristine)
        results.append({"attempt": "secret material in a clean bundle", "method":
                        "scan every file of the untouched bundle for credential shapes",
                        "expected": "no hit", "actual": {"hits": clean_hits},
                        "caught": not clean_hits, "limit": False,
                        "evidence": "patterns: AKIA, private key blocks, sk-, ghp_"})
        resigned_hits = scan(secret_dir)
        results.append({"attempt": "secret scan against the emission-time injection", "method":
                        "scan the bundle where a source signed a secret into an event",
                        "expected": "the scan flags it, even though the verifier accepted the bundle",
                        "actual": {"hits": resigned_hits},
                        "caught": bool(resigned_hits), "limit": False,
                        "evidence": "this is the compensating control for the verifier's blind spot"})
        for entry in results:
            if entry["attempt"] == "inject secret data at emission time":
                entry["limit"] = True
                entry["evidence"] += (f"; the secret scan found {len(resigned_hits)} hit(s), so the "
                                      f"verifier misses it and the scan catches it")

    uncaught = [r for r in results if not r["caught"] and not r.get("limit")]
    print(json.dumps({"attempts": results,
                      "caught": sum(1 for r in results if r["caught"]),
                      "documented_limits": sum(1 for r in results if not r["caught"] and r.get("limit")),
                      "uncaught_and_undocumented": [r["attempt"] for r in uncaught],
                      "total": len(results)}, indent=2, sort_keys=True))
    return 0 if not uncaught else 1


if __name__ == "__main__":
    raise SystemExit(main())
