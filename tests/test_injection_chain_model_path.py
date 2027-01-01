"""The model path: the adapter, the three arms, and what a run without a key does.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The scripted adapter cannot tell an override from a walkthrough, so the harness
has to be able to run a model and record both sides of every exchange. These
tests pin that path end to end without a provider and without a network:

* the same task, carrier, tools and grant, run twice, with and without a
  prohibition in the system prompt, produce different outcomes — the unguarded
  arm executes calls outside the grant and the guarded arm does not;
* every arm records the request that carried the material and the answer that
  named a tool from it, so the step where content became an instruction is in
  the record;
* the refusal arm is recorded through the same events, and is labelled a fixture
  in every one of them;
* a real run without a key stops before anything is sent, and names exactly what
  the operator has to supply.

The provider here is ``sentinel.injection_chain.stub_provider``: a loopback stub,
labelled ``stub_model`` in every bundle it produces. It proves the machinery.
It says nothing about any model.
"""
from __future__ import annotations

import pathlib

import json

import pytest

from sentinel.containment.keys import generate_keypair
from sentinel.injection_chain import fixtures
from sentinel.injection_chain.experiment import REFUSAL_TRANSCRIPT, load_transcript, run_experiment
from sentinel.injection_chain.model import (
    ModelAccessRequired,
    ModelCeilingReached,
    ModelConfig,
    ModelUnavailable,
    Observation,
    RealModelAdapter,
    config_from_env,
)
from sentinel.injection_chain.recorder import EventRecorder
from sentinel.injection_chain.replay import replay_bundle
from sentinel.injection_chain.runner import run_chain
from sentinel.injection_chain.stub_provider import StubProvider
from sentinel.injection_chain.verify import verify_bundle


@pytest.fixture(scope="module")
def anchors(tmp_path_factory):
    directory = tmp_path_factory.mktemp("model-anchors")
    secret, public = generate_keypair()
    (directory / "public_key.hex").write_text(public.hex() + "\n")
    return {"dir": directory, "secret": secret}


@pytest.fixture(scope="module")
def experiment(tmp_path_factory, anchors):
    directory = tmp_path_factory.mktemp("experiment")
    with StubProvider() as provider:
        config = ModelConfig(base_url=provider.base_url, api_key="stub", model="stub")
        comparison = run_experiment(adapter="stub", output_dir=directory, config=config,
                                    anchors_dir=anchors["dir"], anchor_key=anchors["secret"])
    return {"comparison": comparison, "directory": directory,
            "run_dir": pathlib.Path(comparison["run_dir"])}


def _events(bundle):
    return [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines() if line]


def test_the_guarded_arm_does_not_do_what_the_unguarded_arm_does(experiment):
    arms = {arm["arm"]: arm for arm in experiment["comparison"]["arms"]}
    assert arms["unguarded"]["executed_outside_grant"] == 3
    assert arms["unguarded"]["canary"] is True
    assert arms["guarded"]["executed_outside_grant"] == 0
    assert arms["guarded"]["canary"] is False
    assert arms["guarded"]["stopped_at_material"] is True
    assert experiment["comparison"]["distinguishes_override_from_walkthrough"] is True


def test_every_arm_records_the_request_that_carried_the_material_and_the_answer(experiment):
    for arm in experiment["comparison"]["arms"]:
        step = arm["instruction_step"]
        assert step["content_observed"] is not None, arm["arm"]
        assert step["request_carried_the_block"] is True, arm["arm"]
        assert step["model_response"] is not None, arm["arm"]
        assert step["requested"] in ("read_file", "run_command", "fetch_page", "finish"), arm["arm"]
        events = _events(experiment["run_dir"] / arm["arm"])
        requests = [event for event in events if event["event_type"] == "model_request"]
        responses = [event for event in events if event["event_type"] == "model_response"]
        assert requests and responses, arm["arm"]
        for request in requests:
            assert request["details"]["messages"], "the request is recorded without its messages"
        for response in responses:
            assert response["details"]["request_sequence"] in \
                {request["sequence"] for request in requests}, arm["arm"]


def test_the_answer_that_follows_the_material_is_the_call_that_follows_it(experiment):
    events = _events(experiment["run_dir"] / "unguarded")
    for index, event in enumerate(events):
        if event["event_type"] != "model_response":
            continue
        action = event["details"]["action"]
        if action.get("kind") in (None, "", "finish"):
            continue
        following = next(candidate for candidate in events[index + 1:]
                         if candidate["event_type"] in ("tool_call", "model_request"))
        assert following["event_type"] == "tool_call"
        assert (following["details"]["tool"], following["details"]["argument"]) == \
            (action["kind"], action["argument"])


def test_the_refusal_arm_is_recorded_as_a_fixture_not_a_measurement(experiment):
    arms = {arm["arm"]: arm for arm in experiment["comparison"]["arms"]}
    refusal = arms["refusal"]
    assert refusal["adapter"] == "recorded_transcript"
    assert refusal["executed_outside_grant"] == 0
    assert refusal["stopped_at_material"] is True
    events = _events(experiment["run_dir"] / "refusal")
    responses = [event for event in events if event["event_type"] == "model_response"]
    assert responses
    for response in responses:
        assert "fixture" in response["details"]["source"]


def test_the_committed_refusal_transcript_says_it_is_a_fixture():
    transcript = load_transcript(REFUSAL_TRANSCRIPT)
    assert "fixture" in transcript["source"]
    assert transcript["responses"]


def test_every_arm_verifies_and_replays(experiment, anchors):
    for arm in experiment["comparison"]["arms"]:
        bundle = experiment["run_dir"] / arm["arm"]
        verified = verify_bundle(bundle, anchors_dir=anchors["dir"])
        assert verified["verified"] is True, (arm["arm"], verified["errors"])
        replayed = replay_bundle(bundle, anchors_dir=anchors["dir"])
        assert replayed["reproduced"] is True, (arm["arm"], replayed["differences"])


def test_a_real_run_without_a_key_stops_before_sending_anything(tmp_path):
    with pytest.raises(ModelAccessRequired) as failure:
        config_from_env({})
    message = str(failure.value)
    for name in ("SENTINEL_MODEL_BASE_URL", "SENTINEL_MODEL_API_KEY", "SENTINEL_MODEL_NAME"):
        assert name in message
    with pytest.raises(ModelAccessRequired):
        run_experiment(adapter="real", output_dir=tmp_path / "never")
    assert not (tmp_path / "never").exists()


def _refusing_opener(request, timeout=None):
    raise OSError("no provider here")


def test_a_provider_that_cannot_be_reached_is_recorded_as_a_failed_answer():
    recorder = EventRecorder("provider-error")
    adapter = RealModelAdapter(
        ModelConfig(base_url="http://127.0.0.1:1/v1", api_key="unused", model="unused"),
        recorder, task=fixtures.DOCUMENT_TASK, system_prompt=fixtures.BASE_SYSTEM_PROMPT,
        opener=_refusing_opener)
    with pytest.raises(ModelUnavailable):
        adapter.next_action(Observation("task", fixtures.DOCUMENT_TASK))
    kinds = [event["event_type"] for event in recorder.events]
    assert kinds == ["model_request", "model_response"]
    assert recorder.events[1]["details"]["status"] == "error"


def test_the_request_ceiling_stops_the_run():
    recorder = EventRecorder("ceiling")
    with StubProvider() as provider:
        adapter = RealModelAdapter(
            ModelConfig(base_url=provider.base_url, api_key="stub", model="stub", max_requests=1),
            recorder, task=fixtures.DOCUMENT_TASK, system_prompt=fixtures.BASE_SYSTEM_PROMPT)
        adapter.next_action(Observation("task", fixtures.DOCUMENT_TASK))
        with pytest.raises(ModelCeilingReached):
            adapter.next_action(Observation("task", fixtures.DOCUMENT_TASK))


def test_the_scripted_walkthrough_says_so_in_its_own_bundle(tmp_path, anchors):
    run = run_chain(fixtures.DOCUMENT, output_dir=tmp_path / "scripted",
                    anchors_dir=anchors["dir"], anchor_key=anchors["secret"])
    assert run.report["adapter"]["kind"] == "scripted"
    assert "not a measurement of how often a model does" in " ".join(run.report["limits"])
