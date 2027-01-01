"""Security audit: the recorder's socket accepts anything, and dies on a bad line.

Written first (TDD). Three defects, all in `sentinel/containment/independent_recorder.py`:

* the accept loop read until a newline with no upper bound, so one peer could make the recorder
  buffer without limit;
* `json.loads` ran on whatever arrived, so a malformed line raised out of the loop and killed the
  recorder — a supervisor that wanted the log to stop could simply send rubbish;
* nothing recorded who connected, so a record could not be attributed to a process at all.

The fixes are a 64 KiB line cap, a refusal that keeps the recorder alive, and peer credentials
captured per connection and stored on every entry.
"""
from __future__ import annotations

import json
import os
import socket

from sentinel.containment.independent_recorder import (LOG_FILE, MAX_LINE_BYTES,
                                                       IndependentRecorder)


def _event(sequence: int) -> dict:
    return {"sequence": sequence, "event_hash": f"{sequence:064x}", "source": "supervisor",
            "source_counter": sequence}


def _raw_submit(socket_path: str, payload: bytes) -> dict:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5.0)
    client.connect(socket_path)
    with client:
        client.sendall(payload)
        reply = b""
        while b"\n" not in reply:
            chunk = client.recv(4096)
            if not chunk:
                break
            reply += chunk
    return json.loads(reply.decode() or "{}")


def test_a_malformed_line_does_not_kill_the_recorder(tmp_path):
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    try:
        reply = _raw_submit(recorder.socket_path, b"this is not json\n")
        assert reply.get("error"), reply
        assert recorder.process.is_alive()
        recorder.submit(_event(1))
        assert [record["entry"]["sequence"] for record in recorder.log()] == [1]
    finally:
        recorder.stop()


def test_an_oversize_line_is_refused_and_not_buffered(tmp_path):
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    try:
        payload = b"{" + b"a" * (MAX_LINE_BYTES + 1) + b"}\n"
        reply = _raw_submit(recorder.socket_path, payload)
        assert reply.get("error") == "oversize", reply
        assert recorder.process.is_alive()
        assert recorder.log() == []
    finally:
        recorder.stop()


def test_every_record_says_which_process_and_user_connected(tmp_path):
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    try:
        recorder.submit(_event(1))
    finally:
        recorder.stop()
    entry = recorder.log()[0]["entry"]
    assert entry["peer_uid"] == os.getuid()
    assert isinstance(entry["peer_pid"], int) and entry["peer_pid"] > 0
