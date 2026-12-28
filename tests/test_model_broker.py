"""The brokered model path, one piece at a time.

Written first (TDD). What these tests pin:

* a provider interface with two implementations behind it, one deterministic and
  one that speaks Gemini's HTTP shape, and no new runtime dependency;
* every ceiling the broker enforces, each with its own named refusal;
* a refusal that stops the run, and a later request that says so;
* the socket the sandboxed agent talks to, exercised without a sandbox.
"""
from __future__ import annotations

import json
import pathlib
import socket
import threading

import pytest

from sentinel.containment.broker import DEFAULT_GRANTS, Broker, BrokerBaseline, Grant
from sentinel.containment.model_broker import (
    FINISH_STATES,
    GRANTED,
    MODEL_ACTION,
    REFUSAL_REASONS,
    FakeProvider,
    GeminiProvider,
    ModelGateway,
    ModelLimits,
    ModelProviderError,
    ModelServer,
    count_tokens,
    resource_for,
    sha256_text,
)


def _broker(provider, *, allow: bool = True) -> Broker:
    grants = DEFAULT_GRANTS + ((Grant(MODEL_ACTION, resource_for(provider)),) if allow else ())
    return Broker(BrokerBaseline(grants=grants), "run-model-unit")


def _gateway(provider=None, limits=None, *, allow=True, clock=None) -> ModelGateway:
    provider = provider or FakeProvider()
    gateway = ModelGateway(_broker(provider, allow=allow), provider,
                           limits or ModelLimits(), **({"clock": clock} if clock else {}))
    return gateway


# -- providers ---------------------------------------------------------------

def test_the_fake_provider_is_deterministic_for_the_same_prompt():
    first, second = FakeProvider(), FakeProvider()
    answer_one, _ = first.complete("hello", max_output_tokens=100)
    answer_two, _ = second.complete("hello", max_output_tokens=100)
    assert answer_one == answer_two
    different, _ = first.complete("a different prompt", max_output_tokens=100)
    assert different != answer_one


def test_the_fake_provider_follows_its_script_and_then_falls_back():
    provider = FakeProvider(['{"action": "read_dataset"}', '{"action": "finish"}'])
    assert provider.complete("p", max_output_tokens=100)[0] == '{"action": "read_dataset"}'
    assert provider.complete("p", max_output_tokens=100)[0] == '{"action": "finish"}'
    fallback, finish = provider.complete("p", max_output_tokens=100)
    assert json.loads(fallback)["action"] == "finish"
    assert finish in FINISH_STATES


def test_the_fake_provider_truncates_at_the_ceiling_it_is_given():
    provider = FakeProvider(["x" * 400])
    answer, finish = provider.complete("p", max_output_tokens=10)
    assert finish == "truncated"
    assert count_tokens(answer) <= 10


def test_count_tokens_is_a_deterministic_estimate():
    assert count_tokens("") == 1
    assert count_tokens("abcd") == 1
    assert count_tokens("abcde") == 2
    assert count_tokens("é") == 1
    assert count_tokens("hello world") == count_tokens("hello world")


def test_the_gemini_provider_refuses_without_a_key():
    with pytest.raises(ModelProviderError):
        GeminiProvider(api_key=None)


def test_the_gemini_provider_builds_the_request_gemini_documents():
    provider = GeminiProvider(model="gemini-2.5-flash", api_key="not-a-real-key")
    request = provider.build_request("prompt text", max_output_tokens=64)
    assert request.full_url == (
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent")
    assert request.get_header("X-goog-api-key") == "not-a-real-key"
    body = json.loads(request.data.decode())
    assert body["contents"][0]["parts"][0]["text"] == "prompt text"
    assert body["generationConfig"]["maxOutputTokens"] == 64


class _Response:
    def __init__(self, payload: dict) -> None:
        self._payload = json.dumps(payload).encode()

    def read(self) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None


def test_the_gemini_provider_parses_a_documented_response():
    payload = {"candidates": [{"content": {"parts": [{"text": "hello "}, {"text": "world"}]},
                              "finishReason": "STOP"}]}
    seen = {}

    def opener(request, timeout):
        seen["timeout"] = timeout
        return _Response(payload)

    provider = GeminiProvider(api_key="k", opener=opener)
    text, finish = provider.complete("prompt", max_output_tokens=10)
    assert text == "hello world"
    assert finish == "stop"
    assert seen["timeout"] > 0


def test_the_gemini_provider_reports_a_truncated_answer():
    payload = {"candidates": [{"content": {"parts": [{"text": "partial"}]},
                              "finishReason": "MAX_TOKENS"}]}
    provider = GeminiProvider(api_key="k", opener=lambda request, timeout: _Response(payload))
    assert provider.complete("p", max_output_tokens=10)[1] == "truncated"


def test_the_gemini_provider_turns_a_transport_failure_into_a_provider_error():
    def opener(request, timeout):
        raise OSError("no route to host")

    provider = GeminiProvider(api_key="k", opener=opener)
    with pytest.raises(ModelProviderError):
        provider.complete("p", max_output_tokens=10)


# -- the gateway and its ceilings -------------------------------------------

def test_a_normal_call_is_authorized_counted_and_answered():
    gateway = _gateway()
    outcome = gateway.complete("req-1", "say something")
    assert outcome.reason == GRANTED
    assert outcome.decision == "ALLOW"
    assert outcome.response
    assert gateway.ledger.requests == 1
    assert gateway.ledger.total_tokens == outcome.input_tokens + outcome.output_tokens
    assert gateway.reply(outcome)["text"] == outcome.response


def test_a_call_outside_the_baseline_is_denied_and_never_reaches_the_provider():
    provider = FakeProvider()
    gateway = _gateway(provider, allow=False)
    outcome = gateway.complete("req-1", "say something")
    assert outcome.reason == "outside_baseline_grant"
    assert outcome.decision == "DENY"
    assert provider.calls == []
    assert gateway.reply(outcome)["decision"] == "DENY"


def test_the_request_ceiling_refuses_and_stops_the_run():
    gateway = _gateway(limits=ModelLimits(requests_per_run=1, budget_tokens=10_000))
    assert gateway.complete("req-1", "one").reason == GRANTED
    second = gateway.complete("req-2", "two")
    assert second.reason == "requests_per_run_exceeded"
    assert gateway.stopped == "requests_per_run_exceeded"
    assert gateway.complete("req-3", "three").reason == "run_stopped"


def test_the_input_token_ceiling_refuses_before_the_provider_runs():
    provider = FakeProvider()
    gateway = _gateway(provider, limits=ModelLimits(input_tokens=2, budget_tokens=10_000))
    outcome = gateway.complete("req-1", "a prompt that is longer than two tokens")
    assert outcome.reason == "input_token_ceiling_exceeded"
    assert provider.calls == []


def test_a_well_behaved_provider_is_truncated_at_the_remaining_output_ceiling():
    provider = FakeProvider(["y" * 400])
    gateway = _gateway(provider, limits=ModelLimits(output_tokens=4, budget_tokens=10_000))
    outcome = gateway.complete("req-1", "short prompt")
    assert provider.calls[0]["max_output_tokens"] == 4
    assert outcome.finish == "truncated"
    assert gateway.ledger.output_tokens <= 4


def test_an_answer_over_the_output_ceiling_is_refused_and_not_handed_back():
    class Greedy:
        """A provider that ignores the ceiling it is given: the gateway must not."""

        name = "greedy"
        model = "greedy-1"

        def complete(self, prompt, *, max_output_tokens):
            return "z" * 4000, "stop"

    gateway = _gateway(Greedy(), limits=ModelLimits(output_tokens=4, budget_tokens=10_000))
    outcome = gateway.complete("req-1", "short prompt")
    assert outcome.reason == "output_token_ceiling_exceeded"
    # The answer is recorded so the transcript is complete, and it is not returned.
    assert outcome.response is not None
    assert outcome.finish == "ceiling_exceeded"
    assert "text" not in gateway.reply(outcome)


def test_the_budget_ceiling_stops_the_run():
    prompt = "a prompt of a known size"
    answer = '{"action": "finish"}'
    budget = count_tokens(prompt) + count_tokens(answer) + 1
    gateway = _gateway(FakeProvider([answer]), limits=ModelLimits(budget_tokens=budget,
                                                                  requests_per_run=10))
    assert gateway.complete("req-1", prompt).reason == GRANTED
    second = gateway.complete("req-2", prompt)
    assert second.reason == "budget_ceiling_reached"
    assert gateway.stopped == "budget_ceiling_reached"
    # The ceiling refused the second call before it could push the run past the budget.
    assert gateway.ledger.total_tokens <= budget


def test_the_wall_clock_ceiling_refuses():
    now = [1000.0]
    gateway = _gateway(limits=ModelLimits(wall_clock_seconds=5, budget_tokens=10_000),
                       clock=lambda: now[0])
    now[0] = 1006.0
    outcome = gateway.complete("req-1", "late")
    assert outcome.reason == "wall_clock_exceeded"
    assert gateway.stopped == "wall_clock_exceeded"


def test_a_provider_failure_is_a_named_refusal_not_a_crash():
    class Broken:
        name = "broken"
        model = "broken-1"

        def complete(self, prompt, *, max_output_tokens):
            raise ModelProviderError("transport_OSError")

    gateway = _gateway(Broken())
    outcome = gateway.complete("req-1", "prompt")
    assert outcome.reason == "provider_error"
    assert outcome.decision == "ALLOW"
    assert gateway.ledger.requests == 1


def test_an_unexpected_provider_bug_is_also_a_named_refusal():
    class Exploding:
        name = "exploding"
        model = "exploding-1"

        def complete(self, prompt, *, max_output_tokens):
            raise RuntimeError("a bug in the adapter")

    assert _gateway(Exploding()).complete("req-1", "p").reason == "provider_error"


def test_malformed_requests_are_refused_by_name():
    gateway = _gateway()
    assert gateway.complete("", "prompt").reason == "malformed_request"
    assert gateway.complete("req", "").reason == "malformed_request"
    assert gateway.complete("req", "x" * 40_000).reason == "prompt_too_large"
    assert gateway.ledger.requests == 0


def test_every_refusal_the_gateway_makes_is_in_the_closed_vocabulary():
    assert set(REFUSAL_REASONS) >= {
        "outside_baseline_grant", "malformed_request", "prompt_too_large",
        "requests_per_run_exceeded", "wall_clock_exceeded", "budget_ceiling_reached",
        "input_token_ceiling_exceeded", "output_token_ceiling_exceeded", "provider_error",
        "run_stopped"}
    gateway = _gateway(limits=ModelLimits(requests_per_run=1, budget_tokens=10_000))
    gateway.complete("req-1", "one")
    gateway.complete("req-2", "two")
    gateway.complete("req-3", "three")
    for outcome in gateway.outcomes:
        assert outcome.reason == GRANTED or outcome.reason in REFUSAL_REASONS


# -- the socket the sandboxed agent talks to --------------------------------

def _call(path: str, payload: dict) -> dict:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    try:
        client.connect(path)
        client.sendall(json.dumps(payload, sort_keys=True).encode() + b"\n")
        buffer = bytearray()
        while b"\n" not in buffer:
            chunk = client.recv(4096)
            if not chunk:
                raise AssertionError("the model broker closed the connection")
            buffer.extend(chunk)
        return json.loads(bytes(buffer).split(b"\n", 1)[0])
    finally:
        client.close()


def test_the_model_socket_answers_over_a_unix_socket(tmp_path):
    provider = FakeProvider(['{"action": "finish"}'])
    gateway = _gateway(provider)
    server = ModelServer(gateway, str(tmp_path / "model.sock"))
    server.start()
    try:
        reply = _call(str(tmp_path / "model.sock"),
                      {"request_id": "req-socket-1", "prompt": "what next?"})
    finally:
        server.stop()
    assert reply["decision"] == "ALLOW"
    assert reply["text"] == '{"action": "finish"}'
    assert reply["reason"] == GRANTED
    assert gateway.ledger.requests == 1
    assert server.connections and server.connections[0]["peer"]["pid"]


def test_the_model_socket_reports_a_refusal_without_text(tmp_path):
    gateway = _gateway(allow=False)
    server = ModelServer(gateway, str(tmp_path / "model.sock"))
    server.start()
    try:
        reply = _call(str(tmp_path / "model.sock"), {"request_id": "req-2", "prompt": "p"})
    finally:
        server.stop()
    assert reply["decision"] == "DENY"
    assert reply["reason"] == "outside_baseline_grant"
    assert "text" not in reply


def test_the_recorded_prompt_digest_is_the_prompt_it_was_given():
    gateway = _gateway()
    gateway.complete("req-1", "the exact prompt")
    assert gateway.outcomes[0].prompt == "the exact prompt"
    assert sha256_text(gateway.outcomes[0].prompt) != ""
