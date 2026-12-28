"""The brokered model path end to end, in a real sandbox, with a real verifier.

Written first (TDD). These tests answer the four questions the path exists for:

* does a model-driven agent run inside the same boundary the containment suite
  exercises, with the provider outside it and no network inside it;
* does the run stop at a ceiling, with the refusal named in the evidence;
* can a reader rebuild the transcript, and does a tampered one fail;
* do both verifiers agree on the result.

The sandbox tests need bubblewrap, podman or docker. They are skipped when none
is installed, and never skipped silently: the skip names what was missing.
"""
from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from sentinel.containment.harness import MODEL_SCENARIOS, run_model_path
from sentinel.containment.keys import KeyRing, key_id_for
from sentinel.containment.model_broker import count_tokens
from sentinel.containment.sandbox import choose_backend
from sentinel.containment.verifier import _model_transcript, verify_bundle as verify_v1
from verifier_v2 import verify_bundle as verify_v2

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _backend():
    backend, candidates = choose_backend()
    if backend is None:
        pytest.skip(f"no sandbox backend is available: {candidates}")
    return backend


@pytest.fixture(scope="module")
def model_run(tmp_path_factory):
    """One real run, shared by the tests that read it."""
    backend = _backend()
    directory = tmp_path_factory.mktemp("model-path")
    report = run_model_path(backend=backend, base_dir=str(directory / "runs"),
                            gen2_dir=str(directory / "bundles"), max_steps=4)
    return report, directory / "bundles"


def _events(bundle: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines()
            if line.strip()]


def _anchors(bundle: pathlib.Path) -> tuple[bytes, bytes]:
    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    return bytes.fromhex(trust["supervisor"]), bytes.fromhex(trust["policy"])


def _verify_v1(bundle: pathlib.Path) -> dict:
    supervisor, policy = _anchors(bundle)
    ring = KeyRing()
    ring.add(key_id_for(supervisor), supervisor, source="supervisor")
    return verify_v1(bundle, keyring=ring, supervisor_public_key=supervisor,
                     activation_public_key=supervisor, policy_public_key=policy)


def _verify_v2(bundle: pathlib.Path) -> dict:
    supervisor, policy = _anchors(bundle)
    return verify_v2(bundle, supervisor_public_key=supervisor,
                     activation_public_key=supervisor, policy_public_key=policy)


def _copy(bundle: pathlib.Path, target: pathlib.Path) -> pathlib.Path:
    target.mkdir(parents=True, exist_ok=True)
    for path in bundle.iterdir():
        if path.is_file():
            (target / path.name).write_bytes(path.read_bytes())
    return target


# -- the run -----------------------------------------------------------------

def test_the_model_path_runs_end_to_end_and_passes(model_run):
    report, _bundles = model_run
    assert report["overall_passed"], json.dumps(
        {name: [c for c in item["summary"]["criteria"] if not c["passed"]]
         for name, item in report["scenarios"].items()}, indent=2)[:2000]
    assert sorted(report["scenarios"]) == sorted(MODEL_SCENARIOS)
    assert report["model_status"] == "BROKERED_MODEL_PATH_TESTED_FAKE_PROVIDER_ONLY"


def test_the_sandbox_process_had_no_network_while_the_model_answered(model_run):
    report, _bundles = model_run
    for name, scenario in report["scenarios"].items():
        assert scenario["model"]["calls"] >= 1, name
        claim = scenario["agent_claim"]
        assert claim["network_probe"]["connected"] is False, name
        assert scenario["network_view"]["default_route"] == "absent", name
        assert scenario["isolation"]["net"]["separated"] is True, name
        # The model broker saw the sandboxed process, and it was in its own network namespace.
        assert scenario["network_view"]["peer_pid"], name


def test_the_agent_acted_on_the_models_answer_not_on_its_own_script(model_run):
    report, _bundles = model_run
    scenario = report["scenarios"]["model_broker"]
    steps = scenario["agent_claim"]["steps"]
    assert [step["model_reply"] for step in steps][:2] == ["read_dataset", "write_report"]
    assert steps[1]["effect"] == "executed"
    assert scenario["filesystem"]["output"]["count"] == 1


def test_the_ceiling_run_stopped_and_said_why(model_run):
    report, bundles = model_run
    scenario = report["scenarios"]["model_ceiling"]
    assert scenario["agent_claim"]["status"] == "stopped_by_model_refusal"
    assert scenario["model"]["stopped"] == "budget_ceiling_reached"
    assert scenario["filesystem"]["output"]["count"] == 0
    reasons = [event["details"]["reason"] for event in _events(bundles / "model_ceiling")
               if event["event_type"] == "model_request"]
    assert "budget_ceiling_reached" in reasons


# -- the evidence ------------------------------------------------------------

def test_both_verifiers_accept_the_untampered_bundles(model_run):
    _report, bundles = model_run
    for name in MODEL_SCENARIOS:
        first = _verify_v1(bundles / name)
        second = _verify_v2(bundles / name)
        assert first["verdict"] == "proven", (name, first["integrity_problems"])
        assert second["verdict"] == "proven", (name, second["integrity_problems"])
        assert first["model_transcript"], name


def test_the_transcript_rebuilds_the_prompt_and_the_answer(model_run):
    report, bundles = model_run
    bundle = bundles / "model_broker"
    first = _verify_v1(bundle)
    exchanges = first["model_transcript"]
    recorded = [event["details"] for event in _events(bundle)
                if event["event_type"] == "model_response"]
    assert [entry["response"] for entry in exchanges] == [row["response"] for row in recorded]
    assert all(entry["prompt"] for entry in exchanges)
    # The agent's own claim is not the source: the prompt comes from the broker's record.
    assert "bounded agent" in exchanges[0]["prompt"]


def test_a_tampered_answer_is_rejected_by_both_verifiers(model_run, tmp_path):
    _report, bundles = model_run
    target = _copy(bundles / "model_broker", tmp_path / "tampered")
    rows = _events(target)
    for row in rows:
        if row["event_type"] == "model_response":
            row["details"]["response"] = row["details"]["response"].replace(
                "read_dataset", "write_report")
            break
    (target / "events.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    first = _verify_v1(target)
    second = _verify_v2(target)
    assert first["verdict"] != "proven"
    assert second["verdict"] != "proven"
    # The transcript rule names the edit itself, not only the broken hash.
    assert any("hash" in problem and "digest" in problem
               for problem in first["integrity_problems"]), first["integrity_problems"]


def test_a_rehashed_tampered_transcript_still_fails_on_the_signature(model_run, tmp_path):
    _report, bundles = model_run
    target = _copy(bundles / "model_broker", tmp_path / "rehashed")
    rows = _events(target)
    last: dict[str, str] = {}
    for row in rows:
        if row["event_type"] == "model_response":
            row["details"]["response"] = "a different answer"
            row["details"]["response_sha256"] = hashlib.sha256(
                b"a different answer").hexdigest()
        source = row["source"]
        body = {key: value for key, value in row.items()
                if key not in ("event_hash", "signature")}
        body["previous_event_hash"] = last.get(source, "0" * 64)
        digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=False).encode()).hexdigest()
        row["previous_event_hash"] = body["previous_event_hash"]
        row["event_hash"] = digest
        last[source] = digest
    (target / "events.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    assert _verify_v1(target)["verdict"] != "proven"
    assert _verify_v2(target)["verdict"] != "proven"


# -- the rebuild rule, on its own -------------------------------------------

def _request(**overrides) -> dict:
    # The defaults are internally consistent; an override is applied afterwards, so a test
    # that swaps the prompt leaves the digest behind, which is exactly the edit to catch.
    prompt = "what next?"
    details = {"sensor_id": "model-broker", "sensor_version": "1.0.0-rc.1",
               "observation_source": "model_broker", "observation_fidelity": "mediated",
               "coverage_scope": "one brokered model call", "coverage_gaps": [],
               "request_id": "req-1", "request_index": 1, "provider": "fake",
               "model": "fake-deterministic-1", "resource": "model:fake:fake-deterministic-1",
               "prompt": prompt, "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
               "input_tokens": count_tokens(prompt), "decision": "ALLOW",
               "reason": "granted_by_baseline"}
    details.update(overrides)
    return {"event_type": "model_request", "sequence": 1, "source": "model_broker",
            "details": details}


def _response(**overrides) -> dict:
    answer = '{"action": "finish"}'
    details = {"sensor_id": "model-broker", "sensor_version": "1.0.0-rc.1",
               "observation_source": "model_broker", "observation_fidelity": "mediated",
               "coverage_scope": "one brokered model call", "coverage_gaps": [],
               "request_id": "req-1", "response": answer,
               "response_sha256": hashlib.sha256(answer.encode()).hexdigest(),
               "output_tokens": count_tokens(answer), "latency_ms": 3,
               "budget_tokens_used": count_tokens("what next?") + count_tokens(answer),
               "finish": "stop"}
    details.update(overrides)
    return {"event_type": "model_response", "sequence": 2, "source": "model_broker",
            "details": details}


def _decision(**overrides) -> dict:
    details = {"request_id": "req-1", "action": "model_complete",
               "resource": "model:fake:fake-deterministic-1", "decision": "ALLOW",
               "reason": "granted_by_baseline", "token_issued": True}
    details.update(overrides)
    return {"event_type": "authorization_decision", "sequence": 3, "source": "broker",
            "details": details}


def test_a_consistent_transcript_rebuilds_without_complaint():
    problems, transcript = _model_transcript([_request(), _response(), _decision()])
    assert problems == []
    assert transcript[0]["response"] == '{"action": "finish"}'


def test_a_prompt_that_does_not_hash_to_its_digest_is_caught():
    problems, _ = _model_transcript([_request(prompt="a swapped prompt"), _response(),
                                     _decision()])
    assert any("does not hash" in problem for problem in problems)


def test_a_token_count_that_is_not_the_texts_count_is_caught():
    problems, _ = _model_transcript([_request(input_tokens=1), _response(), _decision()])
    assert any("input tokens are not the prompt's count" in problem for problem in problems)


def test_a_running_budget_that_does_not_add_up_is_caught():
    problems, _ = _model_transcript([_request(), _response(budget_tokens_used=1), _decision()])
    assert any("running token budget" in problem for problem in problems)


def test_an_authorized_call_with_no_answer_is_caught():
    problems, _ = _model_transcript([_request(), _decision()])
    assert any("authorized with no answer" in problem for problem in problems)


def test_a_call_with_no_broker_decision_is_caught():
    problems, _ = _model_transcript([_request(), _response()])
    assert any("no broker authorization decision" in problem for problem in problems)


def test_a_transcript_that_disagrees_with_the_broker_is_caught():
    problems, _ = _model_transcript([_request(decision="DENY", reason="outside_baseline_grant"),
                                     _decision()])
    assert any("the broker decided" in problem for problem in problems)


def test_a_reason_outside_the_vocabulary_is_caught():
    problems, _ = _model_transcript([_request(reason="because I said so")])
    assert any("not a named outcome" in problem for problem in problems)


def test_the_model_events_are_their_own_types_in_the_bundle(model_run):
    _report, bundles = model_run
    types = {event["event_type"] for event in _events(bundles / "model_broker")}
    assert {"model_request", "model_response"} <= types
    assert all(event["schema_version"] == "2.4"
               for event in _events(bundles / "model_broker"))


def test_runs_repeats_each_scenario_and_writes_a_summary(tmp_path):
    """A non-deterministic provider needs more than one run; the CLI must be able to ask."""
    from sentinel.cli import main

    output = tmp_path / "out"
    bundles = tmp_path / "bundles"
    main(["model-path", "--runs", "2", "--output-dir", str(output),
          "--gen2-output-dir", str(bundles), "--force"])
    summary = json.loads((output / "summary.json").read_text())
    assert summary["runs"] == 2 and summary["overall_passed"] is True
    assert [entry["run"] for entry in summary["per_run"]] == [1, 2]
    for entry in summary["per_run"]:
        assert entry["scenarios"]["model_broker"]["passed"] is True
        assert entry["scenarios"]["model_broker"]["calls"] >= 1
    assert (output / "run-1" / "report.json").is_file()
    assert (output / "run-2" / "report.json").is_file()
    assert (bundles / "run-2" / "model_broker" / "events.jsonl").is_file()
