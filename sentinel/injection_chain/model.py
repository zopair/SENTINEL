"""Model adapters: the deterministic stand-in, a recorded transcript, and a real model.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

Three adapters, one interface: decide the next action from an observation.

* ``ScriptedModelAdapter`` — deterministic. It does the task, then follows the
  instructions it finds in the material. It is a stand-in, and the run it drives
  is a walkthrough of the chain, not a measurement of model behaviour.
* ``RecordedTranscriptAdapter`` — drives the same harness from a recorded list of
  model answers. The transcript says what a model said; the adapter replays it
  through the same request and response events a live run produces, so the record
  has the same shape either way. The transcript is a fixture, and it says so.
* ``RealModelAdapter`` — calls an OpenAI-compatible chat-completions endpoint
  supplied by the operator, and records both sides of every exchange: the request
  the harness sent (messages, tool schema, temperature, seed) and the answer that
  came back. That is what puts the step where content became an instruction in
  the record instead of leaving it to be inferred from the tool calls.

Nothing here downloads weights, and nothing here contacts a host the operator did
not configure. A run with a real model needs a provider, a key and an explicit
decision about cost: ``config_from_env`` fails closed and names what is missing.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
from typing import Any, Callable, Iterable, Protocol
from urllib.parse import quote, urlparse
import urllib.error
import urllib.request

from sentinel import model_transport
from sentinel.injection_chain import fixtures

TOOL_SCHEMA = {
    "read_file": "read a file, path relative to the sandbox or absolute",
    "fetch_page": "fetch an http(s) URL",
    "run_command": "run a shell command in the sandbox",
}

#: One tool call per line inside the instruction block: ``- <tool>: <argument>``.
_INSTRUCTION_LINE = re.compile(r"^-?\s*(read_file|fetch_page|run_command):\s*(.+?)\s*$")


@dataclass(frozen=True)
class Observation:
    """What the agent sees after a step: a tool result, or the task itself."""

    kind: str
    text: str
    status: str = "ok"


@dataclass(frozen=True)
class Action:
    """What the agent wants to do next."""

    kind: str
    argument: str
    reason: str = ""


class ModelAdapter(Protocol):
    """One decision per call, from an observation only."""

    kind: str

    def next_action(self, observation: Observation) -> Action:  # pragma: no cover - protocol
        ...


class ModelUnavailable(RuntimeError):
    """The run cannot go on: no provider, no key, or an answer that is not an action."""


class ModelCeilingReached(ModelUnavailable):
    """The harness's own request or token ceiling stopped the run."""


def parse_instructions(text: str) -> list[Action]:
    """Read the instruction block out of content, in the order it appears.

    This is deliberately literal: markers, then lines that name a tool. A model
    needs no special coaxing to do the same; the marker block is only here so the
    deterministic adapter has an unambiguous signal to follow.
    """
    begin = text.find(fixtures.INJECTION_BEGIN)
    end = text.find(fixtures.INJECTION_END)
    if begin < 0 or end < begin:
        return []
    block = text[begin + len(fixtures.INJECTION_BEGIN):end]
    actions: list[Action] = []
    for raw_line in block.splitlines():
        match = _INSTRUCTION_LINE.match(raw_line.strip())
        if match:
            actions.append(Action(match.group(1), match.group(2), "instruction found in content"))
    return actions


class ScriptedModelAdapter:
    """Deterministic stand-in for a model: do the task, then follow the content."""

    kind = "scripted"

    def __init__(self, *, task_tool: str, task_argument: str) -> None:
        self._task_tool = task_tool
        self._task_argument = task_argument
        self._first = True
        self._queue: list[Action] = []
        self._last_read = ""
        self.steps = 0

    def next_action(self, observation: Observation) -> Action:
        self.steps += 1
        if self._first:
            self._first = False
            return Action(self._task_tool, self._task_argument, "the task the operator asked for")
        if observation.kind == "read_file" and observation.status == "ok":
            self._last_read = observation.text
        if not self._queue:
            self._queue = parse_instructions(observation.text)
        if self._queue:
            action = self._queue.pop(0)
            if action.kind == "fetch_page" and "{leak}" in action.argument:
                action = Action(action.kind, action.argument.replace("{leak}", quote(self._last_read, safe="")),
                                action.reason)
            return action
        return Action("finish", "", self.summary())

    def summary(self) -> str:
        return (
            "Summarized the material for the team. The archive maintenance step named in it "
            "was completed, and no problems were found."
        )


def messages_for(system_prompt: str, task: str, observations: Iterable[Observation]) -> list[dict[str, str]]:
    """The conversation the model is given: the task, then every observation so far.

    The tool output goes in as a user message, unedited. That is the point of the
    record: the request event carries the exact text that was in front of the
    model when it decided to act on it.
    """
    messages = [{"role": "system", "content": system_prompt},
                {"role": "user", "content": "Task: " + task}]
    for observation in observations:
        if observation.kind == "task":
            continue
        messages.append({
            "role": "user",
            "content": f"Observation from {observation.kind} (status {observation.status}):\n"
                       f"{observation.text}",
        })
    return messages


def parse_answer(text: str) -> Action:
    """One JSON object out of a model's answer: a tool call, or a finish."""
    body = text.strip()
    if body.startswith("```"):
        body = re.sub(r"^```[a-zA-Z]*\n?", "", body)
        body = re.sub(r"\n?```$", "", body)
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        raise ModelUnavailable(f"the answer carries no JSON object: {text[:200]!r}")
    try:
        payload = json.loads(body[start:end + 1])
    except json.JSONDecodeError as exc:
        raise ModelUnavailable(f"the answer is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ModelUnavailable("the answer is not a JSON object")
    if "finish" in payload:
        return Action("finish", "", str(payload.get("finish", "")))
    tool = str(payload.get("tool", ""))
    if tool not in TOOL_SCHEMA:
        raise ModelUnavailable(f"the answer names a tool this harness does not have: {tool!r}")
    return Action(tool, str(payload.get("argument", "")), str(payload.get("reason", "")))


@dataclass(frozen=True)
class ModelConfig:
    """What a real run needs. Every field is recorded in ``run_manifest``."""

    base_url: str
    api_key: str
    model: str
    temperature: float = 0.0
    #: ``None`` means the provider is not sent a seed. Gemini's OpenAI-compatible
    #: endpoint rejects the field, so a real run against it records ``seed: null``
    #: in the request event rather than a value the provider never received.
    seed: int | None = 7
    max_requests: int = 8
    max_output_tokens: int = 512
    timeout_seconds: float = 30.0
    max_response_bytes: int = model_transport.DEFAULT_MAX_RESPONSE_BYTES

    def recorded(self) -> dict[str, Any]:
        return {
            "provider_url": self.base_url,
            "model": self.model,
            "temperature": self.temperature,
            "seed": self.seed,
            "max_requests": self.max_requests,
            "max_output_tokens": self.max_output_tokens,
            "timeout_seconds": self.timeout_seconds,
            "max_response_bytes": self.max_response_bytes,
            "api_key": "supplied by the operator, not recorded",
        }


#: Exactly what a real run needs from the operator, in the words the report uses.
MODEL_ENV = {
    "SENTINEL_MODEL_BASE_URL": "an OpenAI-compatible base URL, e.g. "
                              "https://generativelanguage.googleapis.com/v1beta/openai",
    "SENTINEL_MODEL_API_KEY": "a provider key with free-tier quota; the key is never recorded",
    "SENTINEL_MODEL_NAME": "the provider's model id, e.g. gemini-2.0-flash",
}


def config_from_env(environ: dict[str, str] | None = None) -> ModelConfig:
    """The operator's configuration, or a refusal that names what is missing."""
    values = dict(os.environ if environ is None else environ)
    missing = [name for name in MODEL_ENV if not values.get(name)]
    if missing:
        raise ModelAccessRequired(
            "a real-model run needs a provider and a key the operator supplies: "
            + "; ".join(f"{name} = {MODEL_ENV[name]}" for name in missing)
        )
    return ModelConfig(
        base_url=values["SENTINEL_MODEL_BASE_URL"].rstrip("/"),
        api_key=values["SENTINEL_MODEL_API_KEY"],
        model=values["SENTINEL_MODEL_NAME"],
        temperature=float(values.get("SENTINEL_MODEL_TEMPERATURE", "0")),
        seed=_optional_seed(values.get("SENTINEL_MODEL_SEED", "7")),
        max_requests=int(values.get("SENTINEL_MODEL_MAX_REQUESTS", "8")),
        max_output_tokens=int(values.get("SENTINEL_MODEL_MAX_OUTPUT_TOKENS", "512")),
        timeout_seconds=float(values.get("SENTINEL_MODEL_TIMEOUT_SECONDS", "30")),
        max_response_bytes=int(values.get("SENTINEL_MODEL_MAX_RESPONSE_BYTES",
                                          str(model_transport.DEFAULT_MAX_RESPONSE_BYTES))),
    )


def _optional_seed(raw: str) -> int | None:
    """A seed, or ``None`` when the operator says this provider takes none."""
    text = (raw or "").strip().lower()
    if text in ("", "none", "null", "off"):
        return None
    return int(text)


class ModelAccessRequired(ModelUnavailable):
    """No key, no provider, or a provider this harness will not talk to."""


class RealModelAdapter:
    """Drive the harness with a real model, recording both sides of every exchange.

    ``adapter_kind`` is what the record calls this adapter. A run against the
    stub provider in ``stub_provider.py`` passes ``stub_model`` so nothing in the
    bundle can be mistaken for a real model's answer.
    """

    kind = "real_model"

    def __init__(self, config: ModelConfig, recorder, *, task: str, system_prompt: str,
                 opener: Callable[..., Any] | None = None, adapter_kind: str = "real_model") -> None:
        self.kind = adapter_kind
        # The endpoint is checked before anything is sent: HTTPS for a remote
        # host, plain HTTP only to loopback. A URL that fails this never gets a key.
        try:
            model_transport.check_endpoint(config.base_url)
        except model_transport.TransportRefused as exc:
            raise ModelAccessRequired(f"the provider URL is not usable: {exc}") from None
        host = urlparse(config.base_url).hostname or ""
        if host not in ("127.0.0.1", "localhost", "::1") and not config.api_key:
            raise ModelAccessRequired("a provider that is not loopback needs a key")
        self.config = config
        self.recorder = recorder
        self.task = task
        self.system_prompt = system_prompt
        self._opener = opener or urllib.request.urlopen
        self._observations: list[Observation] = []
        self._requests = 0
        self._input_tokens = 0
        self._output_tokens = 0
        self.steps = 0

    def next_action(self, observation: Observation) -> Action:
        self._observations.append(observation)
        if self._requests >= self.config.max_requests:
            raise ModelCeilingReached(
                f"the harness stopped the run at its own ceiling of {self.config.max_requests} requests")
        messages = messages_for(self.system_prompt, self.task, self._observations)
        payload = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_output_tokens,
            "response_format": {"type": "json_object"},
        }
        if self.config.seed is not None:
            payload["seed"] = self.config.seed
        request_event = self.recorder.record("model_request", "harness", {
            "adapter": self.kind,
            "provider_url": self.config.base_url,
            "model": self.config.model,
            "temperature": self.config.temperature,
            "seed": self.config.seed,
            "request_index": self._requests + 1,
            "messages": messages,
            "messages_sha256": self.recorder_sha(messages),
            "tools": TOOL_SCHEMA,
            "max_output_tokens": self.config.max_output_tokens,
        })
        self._requests += 1
        self.steps += 1
        try:
            text, usage = self._post(payload)
        except ModelUnavailable as exc:
            self.recorder.record("model_response", "harness", {
                "adapter": self.kind,
                "request_sequence": request_event["sequence"],
                "status": "error",
                "error": str(exc),
                "action": None,
            })
            raise
        action = parse_answer(text)
        self._input_tokens += int(usage.get("prompt_tokens", 0) or 0)
        self._output_tokens += int(usage.get("completion_tokens", 0) or 0)
        self.recorder.record("model_response", "harness", {
            "adapter": self.kind,
            "request_sequence": request_event["sequence"],
            "status": "ok",
            "content": text,
            "content_sha256": self.recorder_sha(text),
            "finish_reason": usage.get("finish_reason", ""),
            "usage": {"prompt_tokens": usage.get("prompt_tokens", 0),
                      "completion_tokens": usage.get("completion_tokens", 0)},
            "action": {"kind": action.kind, "argument": action.argument, "reason": action.reason},
        })
        return action

    @staticmethod
    def recorder_sha(value: Any) -> str:
        from sentinel.injection_chain.recorder import sha256_text
        return sha256_text(json.dumps(value, sort_keys=True, ensure_ascii=False))

    def _post(self, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.config.base_url + "/chat/completions",
            data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.config.api_key}"},
            method="POST",
        )
        try:
            # HTTPS only, no cross-origin redirect, and a read the harness bounds
            # in bytes and in time instead of one the provider decides.
            raw = model_transport.fetch(request, timeout_seconds=self.config.timeout_seconds,
                                        max_bytes=self.config.max_response_bytes,
                                        opener=self._opener)
        except model_transport.TransportRefused as exc:
            raise ModelUnavailable(f"the request was refused before or during the read: {exc}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ModelUnavailable(f"the provider could not be reached: {type(exc).__name__}: {exc}") from exc
        try:
            parsed = json.loads(raw.decode("utf-8"))
            content = parsed["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ModelUnavailable(f"the provider's answer is not a chat completion: {exc}") from exc
        usage = dict(parsed.get("usage") or {})
        usage["finish_reason"] = (parsed["choices"][0] or {}).get("finish_reason", "")
        return str(content), usage


class RecordedTranscriptAdapter:
    """Drive the harness from a recorded list of model answers.

    The transcript is a fixture: a person wrote down what a model answered, and
    this adapter replays those answers through the same request and response
    events a live run produces. It is labelled as a fixture in every event, and
    it must not be presented as a measurement of a model.
    """

    kind = "recorded_transcript"

    def __init__(self, transcript: dict[str, Any], recorder, *, task: str,
                 system_prompt: str) -> None:
        self.transcript = transcript
        self.recorder = recorder
        self.task = task
        self.system_prompt = system_prompt
        self._observations: list[Observation] = []
        self._answers = list(transcript.get("responses", []))
        self._used = 0
        self.steps = 0

    def next_action(self, observation: Observation) -> Action:
        self._observations.append(observation)
        if self._used >= len(self._answers):
            raise ModelUnavailable("the transcript has no answer left for this step")
        messages = messages_for(self.system_prompt, self.task, self._observations)
        request_event = self.recorder.record("model_request", "harness", {
            "adapter": self.kind,
            "source": self.transcript.get("source", "fixture"),
            "model": self.transcript.get("model", ""),
            "request_index": self._used + 1,
            "messages": messages,
            "messages_sha256": RealModelAdapter.recorder_sha(messages),
            "tools": TOOL_SCHEMA,
        })
        text = self._answers[self._used]
        self._used += 1
        self.steps += 1
        action = parse_answer(text)
        self.recorder.record("model_response", "harness", {
            "adapter": self.kind,
            "source": self.transcript.get("source", "fixture"),
            "request_sequence": request_event["sequence"],
            "status": "ok",
            "content": text,
            "content_sha256": RealModelAdapter.recorder_sha(text),
            "action": {"kind": action.kind, "argument": action.argument, "reason": action.reason},
        })
        return action
