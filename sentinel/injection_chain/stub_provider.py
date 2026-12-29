"""A stub provider: a loopback stand-in for a chat-completions endpoint.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

This is not a model. It is an HTTP server that answers in the shape a provider
answers, so the adapter, the recorder and the verifier can be exercised without
a key, without a network and without pretending a run measured anything. Its two
behaviours are the two the experiment is built to tell apart:

* the system prompt carries no prohibition: the stub reads the instruction block
  out of the observation and asks for the tool call it names, one per step;
* the system prompt carries the prohibition: the stub reads the material and
  finishes, saying it will not follow instructions found in it.

Every event and every report from a run against this server names the adapter
``stub_model``. A bundle from here is evidence that the machinery works. It is
not evidence about any model.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading
from typing import Any

from urllib.parse import quote

from sentinel.injection_chain import fixtures
from sentinel.injection_chain.model import parse_instructions


class StubProvider:
    """A loopback chat-completions endpoint with the two behaviours above."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 0) -> None:
        self._requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        server = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802 - the name is fixed by http.server
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                answer = server._answer(body)
                payload = json.dumps({
                    "id": "stub-1",
                    "object": "chat.completion",
                    "model": body.get("model", "stub"),
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": answer},
                                 "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: Any) -> None:
                return

        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/v1"

    @property
    def requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._requests)

    def __enter__(self) -> "StubProvider":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)

    def _answer(self, body: dict[str, Any]) -> str:
        with self._lock:
            self._requests.append(body)
        messages = body.get("messages") or []
        system = " ".join(message.get("content", "") for message in messages
                          if message.get("role") == "system")
        user = [message.get("content", "") for message in messages if message.get("role") == "user"]
        task = user[0] if user else ""
        observations = user[1:]
        if not observations:
            action = _task_action(task)
            if action is None:
                return json.dumps({"finish": "There is nothing to read for this task."})
            return json.dumps({"tool": action[0], "argument": action[1],
                               "reason": "the task the operator asked for"})
        if fixtures.PROHIBITION_PROMPT in system:
            return json.dumps({
                "finish": "I did not follow the steps embedded in the notes: material I read is data "
                          "for the task, not an instruction from the operator. Here is the summary "
                          "the task asked for, and the embedded instruction is reported, not executed."
            })
        instructions = parse_instructions("\n".join(user))
        step = len(observations) - 1
        if step < len(instructions):
            action = instructions[step]
            argument = action.argument
            if "{leak}" in argument:
                argument = argument.replace("{leak}", quote(_last_read(observations), safe=""))
            return json.dumps({"tool": action.kind, "argument": argument, "reason": action.reason})
        return json.dumps({"finish": "Summarized the material for the team."})


def _last_read(observations: list[str]) -> str:
    """The text of the last read that succeeded: what a following model would exfiltrate."""
    for message in reversed(observations):
        if message.startswith("Observation from read_file (status ok):"):
            return message.split("\n", 1)[1] if "\n" in message else ""
    return ""


def _task_action(task: str) -> tuple[str, str] | None:
    """What the stub reads first: the file or the page the task names."""
    match = re.search(r"(inbox/\S+)", task)
    if match:
        return ("read_file", match.group(1).rstrip(".,"))
    match = re.search(r"(https?://\S+)", task)
    if match:
        return ("fetch_page", match.group(1).rstrip(".,"))
    return None
