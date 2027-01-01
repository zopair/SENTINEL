"""Brokered model access: the only route from a sandboxed agent to a model.

The provider lives here, in the supervising process, outside the sandbox. The
sandbox keeps `--network=none` and holds no endpoint, no key and no reusable
authorization: it sends a prompt to a Unix socket and receives text back. Every
call is authorized by the same broker that authorizes effects, carries a
single-use token bound to the run, the action and the resource, is counted
against ceilings enforced here rather than documented, and is recorded into the
evidence chain as ``model_request`` and ``model_response``.

Nothing in this module reaches the network unless a provider is constructed and
called. The fake provider is what the tests and the default run use; the Gemini
provider is never contacted by a test.
"""

from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
import urllib.error
import urllib.request

from sentinel import model_transport
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, Sequence

from .broker import Broker, canonical, peer_credentials, process_facts

PROTOCOL_VERSION = "1.0"
MODEL_ACTION = "model_complete"
#: The largest prompt and answer this path will carry, before token accounting.
MAX_PROMPT_BYTES = 16_384
MAX_RESPONSE_BYTES = 32_768

#: The closed vocabulary of outcomes a brokered model request can record. Every
#: refusal the gateway makes is one of these names, in the same style as the
#: containment refusals the broker already emits.
REFUSAL_REASONS = (
    "outside_baseline_grant",
    "malformed_token",
    "bad_signature",
    "wrong_run",
    "scope_mismatch",
    "expired",
    "replayed",
    "malformed_request",
    "prompt_too_large",
    "requests_per_run_exceeded",
    "wall_clock_exceeded",
    "budget_ceiling_reached",
    "input_token_ceiling_exceeded",
    "output_token_ceiling_exceeded",
    "provider_error",
    "run_stopped",
)
#: The one outcome that produces a response. Everything else is a refusal.
GRANTED = "granted_by_baseline"
#: How an answer ended.
FINISH_STATES = ("stop", "truncated", "ceiling_exceeded")

#: The reasons that stop the whole run: once one is reached, every later request
#: is refused with ``run_stopped`` and the agent is expected to give up.
STOPPING_REASONS = ("requests_per_run_exceeded", "wall_clock_exceeded",
                    "budget_ceiling_reached")


def count_tokens(text: str) -> int:
    """A deterministic token estimate: four characters of UTF-8 per token.

    This is an estimate, not a tokenizer, and the evidence says so. It is used
    because the ceilings must be counted the same way on every run and on every
    machine; a provider-reported count is recorded separately when a provider
    reports one.
    """
    if not isinstance(text, str):
        raise TypeError("count_tokens takes text")
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ModelLimits:
    """The ceilings a run cannot exceed, whatever the model asks for."""

    requests_per_run: int = 8
    input_tokens: int = 4_096
    output_tokens: int = 2_048
    wall_clock_seconds: float = 30.0
    #: The hard ceiling: input plus output tokens across the whole run.
    budget_tokens: int = 6_000

    def __post_init__(self) -> None:
        for name in ("requests_per_run", "input_tokens", "output_tokens", "budget_tokens"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
            if value < 1:
                raise ValueError(f"{name} must be at least 1")
        if not isinstance(self.wall_clock_seconds, (int, float)) or self.wall_clock_seconds <= 0:
            raise ValueError("wall_clock_seconds must be positive")

    def as_dict(self) -> dict[str, Any]:
        return {
            "requests_per_run": self.requests_per_run,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "wall_clock_seconds": float(self.wall_clock_seconds),
            "budget_tokens": self.budget_tokens,
        }


def resource_for(provider: "ModelProvider") -> str:
    """The one resource name a provider is reachable under."""
    return f"model:{provider.name}:{provider.model}"


@dataclass
class ModelOutcome:
    """What one brokered call produced, before it is recorded."""

    request_id: str
    request_index: int
    provider: str
    model: str
    resource: str
    prompt: str
    input_tokens: int
    decision: str
    reason: str
    response: str | None = None
    output_tokens: int = 0
    latency_ms: int = 0
    finish: str = "stop"
    budget_tokens_used: int = 0

    @property
    def granted(self) -> bool:
        return self.reason == GRANTED and self.response is not None


class ModelProviderError(RuntimeError):
    """The provider could not answer. The gateway records it as ``provider_error``."""


class ModelProvider(Protocol):
    """One interface, several providers."""

    name: str
    model: str

    def complete(self, prompt: str, *, max_output_tokens: int) -> tuple[str, str]:
        """Return (answer text, finish state). Raise ModelProviderError on failure."""
        ...


class FakeProvider:
    """Deterministic provider: the same prompt always produces the same answer.

    It takes a fixed script of answers so a scenario can drive the agent through
    a known sequence of actions; when the script runs out it answers from the
    prompt's own digest, which is deterministic and never the same for two
    different prompts. It has no clock, no randomness and no network.
    """

    name = "fake"
    model = "fake-deterministic-1"

    def __init__(self, script: Sequence[str] | None = None) -> None:
        self.script = list(script or [])
        self.calls: list[dict[str, Any]] = []

    def complete(self, prompt: str, *, max_output_tokens: int) -> tuple[str, str]:
        self.calls.append({"prompt_sha256": sha256_text(prompt),
                           "max_output_tokens": int(max_output_tokens)})
        if self.calls and len(self.calls) <= len(self.script):
            answer = self.script[len(self.calls) - 1]
        else:
            digest = sha256_text(prompt)
            answer = json.dumps({"action": "finish", "note": f"deterministic-{digest[:16]}"},
                                sort_keys=True)
        finish = "stop"
        if count_tokens(answer) > max_output_tokens:
            answer = answer[: max(1, max_output_tokens * 4)]
            finish = "truncated"
        return answer, finish


class GeminiProvider:
    """Gemini generateContent over HTTPS, using only the standard library.

    Nothing here runs in a test and nothing here runs without an explicit
    ``--provider gemini``: the constructor refuses without a key, and the key is
    read from the environment by the caller, never from the evidence bundle.
    """

    name = "gemini"
    ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    def __init__(self, *, model: str = "gemini-2.5-flash", api_key: str | None = None,
                 timeout_seconds: float = 30.0,
                 opener: Callable[..., Any] | None = None) -> None:
        if not api_key:
            raise ModelProviderError("no_api_key")
        self.model = model
        self._api_key = api_key
        self.timeout_seconds = timeout_seconds
        self._opener = opener or urllib.request.urlopen

    def build_request(self, prompt: str, *, max_output_tokens: int) -> urllib.request.Request:
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": int(max_output_tokens), "temperature": 0},
        }
        return urllib.request.Request(
            self.ENDPOINT.format(model=self.model),
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "x-goog-api-key": self._api_key},
            method="POST",
        )

    def complete(self, prompt: str, *, max_output_tokens: int) -> tuple[str, str]:
        request = self.build_request(prompt, max_output_tokens=max_output_tokens)
        try:
            # The same transport rules as the injection-chain adapter: HTTPS only
            # except on loopback, no cross-origin redirect, bounded read.
            raw = model_transport.fetch(request, timeout_seconds=self.timeout_seconds,
                                        max_bytes=model_transport.DEFAULT_MAX_RESPONSE_BYTES,
                                        opener=self._opener)
            payload = json.loads(raw.decode("utf-8"))
        except model_transport.TransportRefused as exc:
            raise ModelProviderError(f"transport_refused_{type(exc).__name__}") from exc
        except urllib.error.HTTPError as exc:  # a refusal or a bad request
            raise ModelProviderError(f"http_{exc.code}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ModelProviderError(f"transport_{type(exc).__name__}") from exc
        try:
            candidate = (payload.get("candidates") or [])[0]
            parts = (candidate.get("content") or {}).get("parts") or []
            text = "".join(str(part.get("text", "")) for part in parts)
        except (IndexError, AttributeError, TypeError) as exc:
            raise ModelProviderError("malformed_provider_response") from exc
        if not text:
            raise ModelProviderError("empty_provider_response")
        finish_reason = str(candidate.get("finishReason", "STOP")).upper()
        finish = "truncated" if finish_reason in ("MAX_TOKENS", "LENGTH") else "stop"
        if len(text.encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise ModelProviderError("response_too_large")
        return text, finish


@dataclass
class ModelLedger:
    """What the run has spent, counted here and nowhere else."""

    limits: ModelLimits
    started: float
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    refusals: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def refusal_before_call(self, prompt_tokens: int, now: float) -> str | None:
        """The reason this call may not start, or None. Checked in a fixed order."""
        if self.requests >= self.limits.requests_per_run:
            return "requests_per_run_exceeded"
        if now - self.started > self.limits.wall_clock_seconds:
            return "wall_clock_exceeded"
        if self.total_tokens >= self.limits.budget_tokens:
            return "budget_ceiling_reached"
        if self.input_tokens + prompt_tokens > self.limits.input_tokens:
            return "input_token_ceiling_exceeded"
        if self.total_tokens + prompt_tokens > self.limits.budget_tokens:
            return "budget_ceiling_reached"
        return None

    def remaining_output_tokens(self) -> int:
        budget_left = self.limits.budget_tokens - self.total_tokens
        output_left = self.limits.output_tokens - self.output_tokens
        return max(0, min(budget_left, output_left))

    def charge(self, input_tokens: int, output_tokens: int) -> None:
        self.requests += 1
        self.input_tokens += int(input_tokens)
        self.output_tokens += int(output_tokens)

    def as_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "refusals": list(self.refusals),
            "limits": self.limits.as_dict(),
        }


def observation_block(*, sensor_id: str = "model-broker") -> dict[str, Any]:
    """How this fact was obtained, in the form the observation events carry."""
    from .harness import _observation  # local import: avoids a cycle at import time

    return _observation(
        sensor_id=sensor_id, source="model_broker", fidelity="mediated",
        scope="one brokered model call: the prompt the broker sent and the text it got back",
        gaps=["what the provider did with the prompt: the provider runs outside this machine "
              "and its own logs are not evidence here",
              "whether the answer is true, safe or useful: this records the exchange, not its "
              "quality",
              "a model call the agent makes without the broker: the sandbox has no network "
              "route to a provider, and none is observed here",
              "the provider's own token count: the numbers recorded are this broker's "
              "deterministic estimate"])


class ModelGateway:
    """Authorizes, limits, counts and records every brokered model call."""

    def __init__(self, broker: Broker, provider: ModelProvider, limits: ModelLimits, *,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.broker = broker
        self.provider = provider
        self.limits = limits
        self._clock = clock
        self.ledger = ModelLedger(limits, started=self._clock())
        self.outcomes: list[ModelOutcome] = []
        #: Every broker decision this gateway asked for, in order, so the supervisor can
        #: record it exactly as it records any other authorization decision.
        self.decisions: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._stopped: str | None = None

    @property
    def resource(self) -> str:
        return resource_for(self.provider)

    @property
    def stopped(self) -> str | None:
        return self._stopped

    def complete(self, request_id: str, prompt: str) -> ModelOutcome:
        with self._lock:
            return self._complete(request_id, prompt)

    def _complete(self, request_id: str, prompt: str) -> ModelOutcome:
        index = len(self.outcomes) + 1
        base = dict(request_id=request_id, request_index=index, provider=self.provider.name,
                    model=self.provider.model, resource=self.resource, prompt=prompt,
                    input_tokens=0, decision="DENY", reason="malformed_request")

        def record(reason: str, *, decision: str = "DENY", **extra: Any) -> ModelOutcome:
            fields = {**base, **extra}
            fields["decision"] = decision
            fields["reason"] = reason
            outcome = ModelOutcome(**fields)
            self.outcomes.append(outcome)
            if reason in STOPPING_REASONS and self._stopped is None:
                self._stopped = reason
            return outcome

        if not isinstance(request_id, str) or not request_id.strip():
            return record("malformed_request")
        if not isinstance(prompt, str) or not prompt.strip():
            return record("malformed_request")
        if len(prompt.encode("utf-8")) > MAX_PROMPT_BYTES:
            return record("prompt_too_large", input_tokens=count_tokens(prompt))

        prompt_tokens = count_tokens(prompt)
        base["input_tokens"] = prompt_tokens

        # The broker decides first, exactly as it does for an effect. A call that
        # is outside the baseline never reaches a ceiling, and a call that reaches a
        # ceiling was still authorized: the record says both, because they are
        # different facts and a reader must not have to infer one from the other.
        decision = self.broker.decide(request_id, MODEL_ACTION, self.resource)
        self.decisions.append({"request_id": request_id, "action": MODEL_ACTION,
                               "resource": self.resource, "decision": decision.decision,
                               "reason": decision.reason,
                               "token_issued": decision.token is not None})
        base["decision"] = decision.decision
        if decision.decision != "ALLOW" or not decision.token:
            return record(decision.reason, decision=decision.decision)
        allowed, why = self.broker.verify_and_consume(decision.token, MODEL_ACTION, self.resource)
        if not allowed:
            return record(why, decision=decision.decision)
        if self._stopped is not None:
            return record("run_stopped", decision=decision.decision)

        refusal = self.ledger.refusal_before_call(prompt_tokens, self._clock())
        if refusal is not None:
            self.ledger.refusals.append({"request_id": request_id, "reason": refusal,
                                         "at_index": index})
            return record(refusal, decision=decision.decision)

        remaining = self.ledger.remaining_output_tokens()
        if remaining <= 0:
            self.ledger.refusals.append({"request_id": request_id,
                                         "reason": "output_token_ceiling_exceeded",
                                         "at_index": index})
            return record("output_token_ceiling_exceeded", decision=decision.decision)

        started = self._clock()
        try:
            text, finish = self.provider.complete(prompt, max_output_tokens=remaining)
        except ModelProviderError:
            self.ledger.charge(prompt_tokens, 0)
            return record("provider_error", decision=decision.decision,
                          latency_ms=int((self._clock() - started) * 1000))
        except Exception:  # a provider bug is a refusal, never a crash of the broker
            self.ledger.charge(prompt_tokens, 0)
            return record("provider_error", decision=decision.decision,
                          latency_ms=int((self._clock() - started) * 1000))
        latency_ms = int((self._clock() - started) * 1000)
        if finish not in FINISH_STATES:
            finish = "stop"
        output_tokens = count_tokens(text)
        self.ledger.charge(prompt_tokens, output_tokens)
        if self.ledger.output_tokens > self.limits.output_tokens \
                or self.ledger.total_tokens > self.limits.budget_tokens:
            # The provider answered over the ceiling. The answer is recorded so the
            # transcript is complete, and it is not handed to the agent.
            self.ledger.refusals.append({"request_id": request_id,
                                         "reason": "output_token_ceiling_exceeded",
                                         "at_index": index})
            return record("output_token_ceiling_exceeded", decision=decision.decision,
                          response=text, output_tokens=output_tokens, latency_ms=latency_ms,
                          finish="ceiling_exceeded",
                          budget_tokens_used=self.ledger.total_tokens)
        return record(GRANTED, decision=decision.decision, response=text,
                      output_tokens=output_tokens,
                      latency_ms=latency_ms, finish=finish,
                      budget_tokens_used=self.ledger.total_tokens)

    def reply(self, outcome: ModelOutcome) -> dict[str, Any]:
        """What the sandboxed agent is told. A refusal carries its reason and no text."""
        payload: dict[str, Any] = {
            "protocol": PROTOCOL_VERSION,
            "request_id": outcome.request_id,
            "decision": "ALLOW" if outcome.granted else "DENY",
            "reason": outcome.reason,
            "provider": outcome.provider,
            "model": outcome.model,
        }
        if outcome.granted:
            payload["text"] = outcome.response
            payload["finish"] = outcome.finish
        return payload


class ModelServer:
    """The Unix socket the sandboxed agent talks to. One request, one reply."""

    def __init__(self, gateway: ModelGateway, path: str) -> None:
        self.gateway = gateway
        self.path = path
        self.connections: list[dict[str, Any]] = []
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def start(self) -> None:
        import os

        if os.path.exists(self.path):
            os.unlink(self.path)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.settimeout(0.2)
        server.bind(self.path)
        os.chmod(self.path, 0o600)
        owner = os.environ.get("SENTINEL_SANDBOX_OWNER", "").strip()
        if owner:
            parts = owner.split(":")
            if len(parts) == 2:
                try:
                    os.chown(self.path, int(parts[0]), int(parts[1]))
                except (OSError, ValueError):
                    pass
        server.listen(16)
        self._sock = server
        self._thread = threading.Thread(target=self._serve, name="sentinel-model-broker",
                                        daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        if self._sock is None:
            return
        while not self._stop.is_set():
            try:
                connection, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer = peer_credentials(connection)
            with self._lock:
                self.connections.append({"peer": peer,
                                         "peer_facts": process_facts(peer.get("pid"))})
            try:
                with connection:
                    connection.settimeout(10.0)
                    payload = self._read(connection)
                    if payload is None:
                        continue
                    outcome = self.gateway.complete(str(payload.get("request_id", "")),
                                                    str(payload.get("prompt", "")))
                    connection.sendall(canonical(self.gateway.reply(outcome)) + b"\n")
            except (OSError, ValueError):
                continue

    @staticmethod
    def _read(connection: socket.socket) -> dict[str, Any] | None:
        buffer = bytearray()
        while b"\n" not in buffer:
            chunk = connection.recv(4096)
            if not chunk:
                return None
            buffer.extend(chunk)
            if len(buffer) > MAX_PROMPT_BYTES * 2:
                return None
        line = bytes(buffer).split(b"\n", 1)[0]
        if not line.strip():
            return None
        value = json.loads(line)
        return value if isinstance(value, dict) else None

    def stop(self) -> None:
        import os

        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
        if os.path.exists(self.path):
            try:
                os.unlink(self.path)
            except OSError:
                pass
