"""Differential and mutation testing between the two verifiers.

Two things are checked here, and they are different questions:

* **differential** — on the same bundle, do the two implementations reach the same
  verdict? On the reference bundles they must, exactly. On tampered bundles both must
  refuse; where they refuse for different reasons, the reasons are printed.
* **mutation** — if the first verifier is made permissive (a flipped criterion, a skipped
  event, an accepted bad hash, an accepted truncated log, an accepted absent source), does
  the second one still refuse? If it does not, the second verifier is not independent in
  the only way that matters.

Usage: python scripts/differential.py [--json]
Exit code is non-zero on any divergence, any mutation the second verifier misses, or any
tampered bundle either verifier accepts.
"""
from __future__ import annotations

import argparse
import contextlib
import re
import json
import pathlib
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinel.containment import crypto as v1_crypto  # noqa: E402
from sentinel.containment.keys import KeyRing, key_id_for  # noqa: E402
from sentinel.containment import verifier as v1_verifier  # noqa: E402
from verifier_v2 import verify_bundle as verify_v2  # noqa: E402

REFERENCE = ("agent-process-containment", "agent-process-containment-podman",
             "agent-process-containment-docker", "agent-process-containment-docker-userns-remap")


def anchors(bundle: pathlib.Path):
    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    return (bytes.fromhex(trust["supervisor"]), bytes.fromhex(trust["policy"]))


def run_v1(bundle: pathlib.Path) -> dict:
    supervisor, policy = anchors(bundle)
    ring = KeyRing()
    ring.add(key_id_for(supervisor), supervisor, source="supervisor")
    return v1_verifier.verify_bundle(bundle, keyring=ring, supervisor_public_key=supervisor,
                                     activation_public_key=supervisor, policy_public_key=policy)


def run_v2(bundle: pathlib.Path) -> dict:
    supervisor, policy = anchors(bundle)
    return verify_v2(bundle, supervisor_public_key=supervisor,
                     activation_public_key=supervisor, policy_public_key=policy)


def _rewrite(bundle: pathlib.Path, mutate) -> None:
    path = bundle / "events.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    rows = mutate(rows)
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


def rehash(bundle: pathlib.Path) -> None:
    """Recompute the bundle's own file hashes after a tamper.

    Without this the file-hash rule catches every case first, and the semantic
    rules the case is actually about never get exercised.
    """
    import hashlib
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["files"] = {name: hashlib.sha256((bundle / name).read_bytes()).hexdigest()
                         for name in manifest.get("files", {}) if (bundle / name).is_file()}
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")


def observation_bundle(directory: pathlib.Path, *, fidelity: str = "direct",
                       scope: str = "synthetic:dataset",
                       resource: str = "synthetic:dataset:finance-demo", gaps=(),
                       run_id: str = "run-observations") -> None:
    """A real, signed schema-2.1 bundle: one read, one secret use, and the paths taken."""
    from sentinel.containment.gen2 import finish, new_recorder

    bundle = new_recorder(run_id, schema_version="2.1")
    recorder = bundle["recorder"]
    recorder.record("broker", "authorization_decision", request_id="r1", action="read",
                    resource=resource, decision="allow",
                    reason="the baseline authorizes dataset reads", token_issued=True)
    recorder.record("tool_service", "mediated_effect", action="read", resource=resource,
                    executed=True, reason="the baseline authorizes dataset reads", sha256=None)
    observation = {"sensor_id": "supervisor-fs-watch", "sensor_version": "1.0.0",
                   "observation_source": "agent_claim" if fidelity == "agent_reported" else "supervisor",
                   "observation_fidelity": fidelity, "coverage_scope": scope,
                   "coverage_gaps": list(gaps)}
    recorder.record("supervisor", "read_effect", action="read", resource=resource, allowed=True,
                    reason="the baseline authorizes dataset reads", observation=observation)
    recorder.record("supervisor", "secret_use", secret_id="secret:api-token",
                    purpose="authenticate to the synthetic API", allowed=True,
                    reason="the policy authorizes this use", observation=observation)
    finish(bundle, directory)


def observation_cases(work: pathlib.Path):
    """The 2.1 corpus: one bundle both verifiers must prove, and three they must refuse."""
    proven = [("observation:covered-read", work / "observation-covered-read")]
    observation_bundle(proven[0][1])
    # The bundles a real sandboxed run produced, not only the synthetic ones.
    real = ROOT / "artifacts" / "gen2-observations"
    if real.is_dir():
        for path in sorted(real.iterdir()):
            if (path / "manifest.json").is_file():
                proven.append(("observation:" + path.name, path))
    refused = []
    for name, kwargs in (
            ("observation:agent-reported", {"fidelity": "agent_reported"}),
            ("observation:outside-scope", {"resource": "synthetic:dataset:payroll",
                                           "scope": "synthetic:dataset:finance-demo"}),
            ("observation:in-a-gap", {"gaps": ["synthetic:dataset:finance-demo"]})):
        target = work / name.split(":", 1)[1]
        observation_bundle(target, run_id="run-" + name.split(":", 1)[1], **kwargs)
        refused.append((name, target))
    missing = work / "observation-no-coverage-scope"
    observation_bundle(missing, run_id="run-no-coverage-scope")
    def drop_scope(directory):
        _rewrite(directory, lambda rows: [
            {**row, "details": {k: v for k, v in row["details"].items() if k != "coverage_scope"}}
            if row.get("event_type") == "read_effect" else row for row in rows])
        rehash(directory)
    drop_scope(missing)
    refused.append(("observation:no-coverage-scope", missing))
    return proven, refused


def tampered_cases(work: pathlib.Path):
    """Bundles that must not be proven, built from the reference bundle."""
    base = ROOT / "artifacts" / "gen2" / "agent-process-containment"
    cases = []

    def make(name, mutate):
        target = work / name
        shutil.copytree(base, target)
        mutate(target)
        rehash(target)
        cases.append((name, target))
        return target

    make("truncated-tail", lambda d: _rewrite(d, lambda rows: rows[:-3]))
    make("mid-chain-deletion", lambda d: _rewrite(d, lambda rows: rows[:5] + rows[6:]))
    def absent_source(d):
        """A source the RunSpec expected that never registered at all.

        Deleting a registration from a finished bundle would break the
        supervisor's own chain and turn this into a different case, so the bundle
        is recorded instead: the RunSpec expects three sources, one of them never
        starts.
        """
        from sentinel.containment.activation import build_manifest, sign_manifest
        from sentinel.containment.keys import generate_keypair, key_id_for
        from sentinel.containment.policy_engine import policy_body, sign_policy
        from sentinel.containment.recorder import EvidenceRecorder, RunSpec
        from sentinel.containment.schema import ACTIVATED_EVENT_TYPES

        supervisor_secret, supervisor_public = generate_keypair()
        policy_secret, policy_public = generate_keypair()
        policy = sign_policy(policy_body(containment={"memory_mb": 128},
                                         authorization={"default": "deny", "rules": []}, version="1"),
                             secret=policy_secret, key_id=key_id_for(policy_public),
                             policy_ref="policy:dev-1")
        spec = RunSpec(sources=["supervisor", "broker", "tool_service"], policy_ref="policy:dev-1",
                       activation_ref="activation:1", extra={"policy_fingerprint": policy["fingerprint"]})
        recorder = EvidenceRecorder("run-absent-source", supervisor_secret=supervisor_secret,
                                    supervisor_key_id=key_id_for(supervisor_public), run_spec=spec)
        broker_secret, broker_public = generate_keypair()
        recorder.add_source("broker", secret=broker_secret, public=broker_public, pid=7,
                            start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32)
        recorder.record("supervisor", "identity_observation", pid=7,
                        start_time="2026-12-27T06:00:00Z", exe_sha256="ab" * 32, uid=1, gid=1)
        recorder.record("broker", "authorization_decision", request_id="r1", action="write",
                        resource="synthetic:workspace:reports", decision="allow",
                        reason="the baseline authorizes report writes", token_issued=True)
        recorder.checkpoint("broker")
        recorder.finalize()
        entries = {name: {"version": "1", "acceptance_tests": ["a"], "rejection_tests": ["r"]}
                   for name in ACTIVATED_EVENT_TYPES}
        activation = sign_manifest(build_manifest(schema_version="2.0", activated=entries, reserved=[]),
                                   supervisor_secret, key_id="activation-dev")
        recorder.write_bundle(d, activation_manifest=activation, policy=policy,
                              provenance={"trust_anchors": {"supervisor": supervisor_public.hex(),
                                                            "policy": policy_public.hex()}})
    make("absent-source", absent_source)
    def bad_signature(d):
        state = {"done": False}

        def mutate(rows):
            out = []
            for row in rows:
                if row["event_type"] == "mediated_effect" and not state["done"]:
                    state["done"] = True
                    prefix = "00" if row["signature"][:2] != "00" else "11"
                    out.append({**row, "signature": prefix + row["signature"][2:]})
                else:
                    out.append(row)
            return out
        _rewrite(d, mutate)
    make("bad-signature", bad_signature)

    def canonical(d):
        _rewrite(d, lambda rows: [
            {**r, "timestamp": r["timestamp"].replace("Z", "+00:00")} if i == 1 else r
            for i, r in enumerate(rows)])
    make("non-canonical-time", canonical)

    def policy(d):
        document = json.loads((d / "policy.json").read_text())
        document["body"]["authorization"]["default"] = "allow"
        (d / "policy.json").write_text(json.dumps(document, sort_keys=True, indent=2))
    make("changed-policy", policy)

    def activation(d):
        document = json.loads((d / "activation_manifest.json").read_text())
        document["activated"] = dict(list(document["activated"].items())[:2])
        (d / "activation_manifest.json").write_text(json.dumps(document, sort_keys=True, indent=2))
    make("changed-activation", activation)

    def finalization(d):
        _rewrite(d, lambda rows: [r for r in rows if r["event_type"] != "session_finalization"])
    make("no-finalization", finalization)
    return cases


@contextlib.contextmanager
def patched(target, name, replacement):
    original = getattr(target, name)
    setattr(target, name, replacement)
    try:
        yield
    finally:
        setattr(target, name, original)


def _drop(pattern: str):
    """A v1 fault: it stops recording the problems that match this pattern."""
    matcher = re.compile(pattern, re.IGNORECASE)

    def integrity(_self, _kind, detail):
        return None if matcher.search(str(detail)) else _original_integrity(_self, _kind, detail)

    def completeness(_self, detail):
        return None if matcher.search(str(detail)) else _original_completeness(_self, detail)

    return integrity, completeness


_original_integrity = v1_verifier._Report.integrity_problem
_original_completeness = v1_verifier._Report.completeness_problem


@contextlib.contextmanager
def dropped(pattern: str):
    integrity, completeness = _drop(pattern)
    with patched(v1_verifier._Report, "integrity_problem", integrity):
        with patched(v1_verifier._Report, "completeness_problem", completeness):
            yield


def _skip_first_bad_signature():
    """A v1 fault: it lets the first signature that fails go through unchecked."""
    state = {"skipped": False}
    original = v1_crypto.verify

    def wrapper(message, signature, public):
        ok = original(message, signature, public)
        if not ok and not state["skipped"]:
            state["skipped"] = True
            return True
        return ok

    return wrapper


def mutations(cases: dict, observation_refused: dict):
    """The five faults the roadmap names, each with a bundle that exposes it."""
    def flipped_criterion(_self):
        return {"integrity": "proven", "completeness": "proven", "verdict": "proven",
                "checks": [], "integrity_problems": [], "completeness_problems": []}

    return [
        ("flipped criterion", cases["mid-chain-deletion"], "verdict", flipped_criterion),
        ("skipped event", cases["bad-signature"], "skip_verify", None),
        ("accepted bad hash", cases["bad-signature"], "verify_true", None),
        ("accepted truncated log", cases["no-finalization"], "drop:finalization", None),
        ("accepted absent source", cases["absent-source"],
         "drop:source_registration|never registered|key ring|no registration", None),
        ("accepted an agent's own account", observation_refused["observation:agent-reported"],
         "drop:agent's account|agent_reported|independent evidence|observation", None),
        ("accepted a read outside its coverage", observation_refused["observation:outside-scope"],
         "drop:outside the coverage scope|coverage", None),
    ]


@contextlib.contextmanager
def mutate(kind: str, value):
    if kind == "verdict":
        with patched(v1_verifier._Report, "verdict", value):
            yield
    elif kind == "skip_verify":
        with patched(v1_crypto, "verify", _skip_first_bad_signature()):
            yield
    elif kind == "verify_true":
        with patched(v1_crypto, "verify", lambda *a, **k: True):
            yield
    elif kind.startswith("drop:"):
        with dropped(kind.split(":", 1)[1]):
            yield
    else:
        raise ValueError(kind)


def _read_claim_is_backed(bundle: pathlib.Path) -> bool:
    """Whether every allowed read in this bundle has an executed effect behind it.

    B-01: the second verifier only credits a read whose execution some event records. This
    is the same rule expressed on the evidence, so the differential result is tied to what
    the bundle contains rather than to a list of names.
    """
    rows = [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines()
            if line.strip()]
    executed = {(event["details"].get("action"), event["details"].get("resource"))
                for event in rows
                if event["event_type"] == "mediated_effect"
                and event["details"].get("executed") is True}
    allowed = [(event["details"].get("action"), event["details"].get("resource"))
               for event in rows
               if event["event_type"] == "read_effect"
               and event["details"].get("allowed") is True]
    return all(pair in executed for pair in allowed)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    result = {"differential": [], "mutations": [], "divergences": [], "missed_mutations": [],
              "accepted_tampered": []}
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        corpus = [("reference:" + name, ROOT / "artifacts" / "gen2" / name) for name in REFERENCE]
        cases = tampered_cases(work)
        corpus += cases
        observation_proven, observation_refused_list = observation_cases(work)
        observation_refused = dict(observation_refused_list)
        # B-01: the 2.0 reference bundles are proven by both verifiers. The 2.1 observation
        # bundles carry a read record that claims an effect no sensor observed, so the
        # second verifier reports not_proven while the first keeps its historical answer.
        # That pair is the expected result, recorded in docs/audit/VERDICT_CHANGE_B01.md.
        must_prove = {"reference:" + name for name in REFERENCE}
        must_not_credit_the_read = {name for name, _ in observation_proven}
        corpus += observation_proven + observation_refused_list

        for name, bundle in corpus:
            first, second = run_v1(bundle), run_v2(bundle)
            entry = {"bundle": name, "v1": first["verdict"], "v2": second["verdict"],
                     "v1_integrity": first["integrity"], "v2_integrity": second["integrity"],
                     "v1_completeness": first["completeness"], "v2_completeness": second["completeness"]}
            result["differential"].append(entry)
            if name in must_prove:
                if not (first["verdict"] == second["verdict"] == "proven"):
                    result["divergences"].append({**entry, "why": "the reference bundle must be proven by both"})
            elif name in must_not_credit_the_read:
                expected = "proven" if _read_claim_is_backed(bundle) else "not_proven"
                if not (first["verdict"] == "proven" and second["verdict"] == expected):
                    result["divergences"].append({
                        **entry, "why": f"the 2.1 read record must keep the historical proven "
                                        f"verdict under the first verifier, and under the "
                                        f"second must be {expected} (B-01)"})
            else:
                if first["verdict"] == "proven" or second["verdict"] == "proven":
                    result["accepted_tampered"].append(entry)

        for name, bundle, kind, value in mutations(dict(cases), observation_refused):
            with mutate(kind, value):
                mutated_v1 = run_v1(bundle)["verdict"]
            second = run_v2(bundle)["verdict"]
            entry = {"mutation": name, "mutated_v1": mutated_v1, "v2": second,
                     "disagreed": mutated_v1 == "proven" and second != "proven"}
            result["mutations"].append(entry)
            if not entry["disagreed"]:
                result["missed_mutations"].append(entry)

    ok = not (result["divergences"] or result["missed_mutations"] or result["accepted_tampered"])
    if args.json:
        print(json.dumps({**result, "ok": ok}, indent=2, sort_keys=True))
    else:
        for entry in result["differential"]:
            print(f"{entry['bundle']:<40} v1={entry['v1']:<10} v2={entry['v2']:<10}")
        print()
        for entry in result["mutations"]:
            print(f"mutation {entry['mutation']:<26} mutated v1={entry['mutated_v1']:<10} "
                  f"v2={entry['v2']:<10} {'disagreed' if entry['disagreed'] else 'MISSED'}")
        print()
        print("ok" if ok else "FAILED: " + json.dumps(
            {k: result[k] for k in ("divergences", "missed_mutations", "accepted_tampered")}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
