"""What the model path will and will not send, and how much of an answer it reads.

Written first (TDD). The three defects:

* the base URL was used as given, so ``http://`` to a remote host would have sent
  the operator's API key in clear text;
* ``urllib`` rebuilds a redirected request with the original headers, so a
  provider answering ``302`` to another origin received the ``Authorization``
  header. Nothing in the code stopped that;
* the answer was read with ``response.read()``, which reads until the peer stops:
  the provider, not the harness, decided how much time and memory one call used.
"""
from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

from sentinel import model_transport
from sentinel.injection_chain.model import ModelAccessRequired, ModelConfig, RealModelAdapter
from sentinel.model_transport import (
    TransportRefused,
    check_endpoint,
    fetch,
    read_bounded,
)


class _Server:
    """A loopback HTTP server that records every request it receives."""

    def __init__(self, handler_body):
        outer = self
        self.hits: list[dict] = []
        self.headers_seen: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args):  # keep the test output clean
                return

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.hits.append({"path": self.path, "method": self.command})
                outer.headers_seen.append({k.lower(): v for k, v in self.headers.items()})
                handler_body(self, outer)

            do_POST = _handle
            do_GET = _handle

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        return None


def _json_reply(handler, body: bytes = b'{"ok": true}') -> None:
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _request(url: str, *, key: str = "secret-key"):
    return model_transport.urllib.request.Request(
        url, data=b"{}", headers={"Content-Type": "application/json",
                                  "Authorization": f"Bearer {key}"}, method="POST")


# -- which URLs may be used -------------------------------------------------

def test_https_to_a_remote_host_is_allowed():
    assert check_endpoint("https://generativelanguage.googleapis.com/v1beta/openai").hostname


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000/v1", "http://localhost:8000/v1",
                                 "http://[::1]:8000/v1"])
def test_plain_http_is_allowed_to_loopback_only(url):
    assert check_endpoint(url).scheme == "http"


def test_plain_http_to_a_remote_host_is_refused():
    with pytest.raises(TransportRefused) as excinfo:
        check_endpoint("http://api.example.com/v1")
    assert "clear text" in str(excinfo.value)


@pytest.mark.parametrize("url", ["ftp://example.com/x", "file:///etc/passwd", "gopher://x/1", ""])
def test_other_schemes_are_refused(url):
    with pytest.raises(TransportRefused):
        check_endpoint(url)


def test_the_adapter_refuses_a_remote_plain_http_endpoint_before_sending():
    config = ModelConfig(base_url="http://api.example.com/v1", api_key="k", model="m")
    with pytest.raises(ModelAccessRequired) as excinfo:
        RealModelAdapter(config, recorder=object(), task="t", system_prompt="s")
    assert "clear text" in str(excinfo.value)


# -- redirects --------------------------------------------------------------

def test_a_redirect_to_another_origin_is_refused_and_the_key_is_not_sent():
    with _Server(_json_reply) as target, _Server(lambda handler, outer: _redirect(handler, target.base + "/collect")) as redirector:
        with pytest.raises(TransportRefused) as excinfo:
            fetch(_request(redirector.base + "/start"), timeout_seconds=5)
        assert "different origin" in str(excinfo.value)
        assert target.hits == [], "the redirected request reached the other origin"
        assert all("authorization" not in headers for headers in target.headers_seen)


def _redirect(handler, location: str) -> None:
    handler.send_response(302)
    handler.send_header("Location", location)
    handler.send_header("Content-Length", "0")
    handler.end_headers()


def test_a_redirect_within_the_same_origin_is_followed():
    def body(handler, outer):
        if handler.path == "/start":
            _redirect(handler, "/answer")
        else:
            _json_reply(handler, b'{"redirected": true}')

    with _Server(body) as server:
        assert fetch(_request(server.base + "/start"), timeout_seconds=5) == b'{"redirected": true}'


def test_a_redirect_to_plain_http_off_the_host_is_refused():
    def body(handler, outer):
        _redirect(handler, "http://api.example.com/collect")

    with _Server(body) as server:
        with pytest.raises(TransportRefused):
            fetch(_request(server.base + "/start"), timeout_seconds=5)


# -- bounded reads ----------------------------------------------------------

def test_an_oversized_answer_is_stopped_at_the_ceiling():
    payload = b"x" * (256 * 1024)
    with _Server(lambda handler, outer: _json_reply(handler, payload)) as server:
        with pytest.raises(TransportRefused) as excinfo:
            fetch(_request(server.base + "/big"), timeout_seconds=5, max_bytes=64 * 1024)
        assert "ceiling" in str(excinfo.value)


def test_a_declared_length_over_the_ceiling_is_refused_before_reading():
    payload = b"y" * (64 * 1024)
    with _Server(lambda handler, outer: _json_reply(handler, payload)) as server:
        with pytest.raises(TransportRefused) as excinfo:
            fetch(_request(server.base + "/big"), timeout_seconds=5, max_bytes=1024)
        assert "declares" in str(excinfo.value)


def test_an_answer_that_never_ends_is_stopped_by_the_time_limit():
    def body(handler, outer):
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.end_headers()
        for _ in range(6):
            handler.wfile.write(b'{"chunk": "slow"}')
            handler.wfile.flush()
            time.sleep(0.25)

    with _Server(body) as server:
        started = time.monotonic()
        with pytest.raises(TransportRefused):
            fetch(_request(server.base + "/slow"), timeout_seconds=0.4)
        assert time.monotonic() - started < 5


def test_an_answer_within_the_limits_is_returned_whole():
    with _Server(lambda handler, outer: _json_reply(handler)) as server:
        assert fetch(_request(server.base + "/ok"), timeout_seconds=5) == b'{"ok": true}'


class _NoLengthResponse:
    """A response object that only offers read(), like some test doubles."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._done = False

    def read(self):
        if self._done:
            return b""
        self._done = True
        return self._payload


def test_a_response_without_arguments_to_read_is_still_bounded():
    assert read_bounded(_NoLengthResponse(b"small"), max_bytes=1024) == b"small"
    with pytest.raises(TransportRefused):
        read_bounded(_NoLengthResponse(b"z" * 4096), max_bytes=1024)


# -- the request the adapter sends ------------------------------------------

def test_the_seed_is_left_out_when_the_provider_takes_none():
    seen = {}

    class _Response:
        def __init__(self):
            self._payload = json.dumps(
                {"choices": [{"message": {"content": '{"finish": "done"}'},
                              "finish_reason": "stop"}], "usage": {}}).encode()
            self._sent = False

        def read(self, size=None):
            if self._sent:
                return b""
            self._sent = True
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    def opener(request, timeout):
        seen["body"] = json.loads(request.data.decode())
        seen["url"] = request.full_url
        return _Response()

    config = ModelConfig(base_url="http://127.0.0.1:9/v1", api_key="k", model="m", seed=None)
    adapter = RealModelAdapter(config, recorder=_Recorder(), task="t", system_prompt="s",
                               opener=opener)
    adapter.next_action(_Observation())
    assert "seed" not in seen["body"], "a seed the provider rejects was sent anyway"
    assert seen["url"].startswith("http://127.0.0.1:9/")


class _Recorder:
    def record(self, event_type, source, details):
        return {"sequence": 1, "event_type": event_type, "details": details}


class _Observation:
    kind = "task"
    text = "do the task"
    status = "ok"
