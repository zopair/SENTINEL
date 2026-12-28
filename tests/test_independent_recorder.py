"""B-06: a recorder in its own process, and the boundary of what that proves.

Written first (TDD). The positive tests show that a separate process can hold its own key and
sign what it was given. The negative tests are the point: the supervisor can stop it, can rewrite
its log, and can feed it anything, so separation of *control* is not achieved on one free machine.
The last test says that in the same words as the report.
"""
from __future__ import annotations

import json
import pathlib

from sentinel.containment.independent_recorder import (LOG_FILE, IndependentRecorder,
                                                       verify_recorder_log)


def _event(sequence: int) -> dict:
    return {"sequence": sequence, "event_hash": f"{sequence:064x}", "source": "supervisor",
            "source_counter": sequence}


def _recorded(tmp_path, count: int = 3):
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    events = [_event(sequence) for sequence in range(1, count + 1)]
    for event in events:
        recorder.submit(event)
    recorder.stop()
    return recorder, events


def test_a_separate_process_records_what_it_is_given(tmp_path):
    recorder, events = _recorded(tmp_path)
    assert recorder.pid is not None and recorder.pid != __import__("os").getpid()
    assert verify_recorder_log(recorder.directory, events,
                               public_key=recorder.public_key) == []


def test_an_event_the_recorder_never_saw_is_caught(tmp_path):
    recorder, events = _recorded(tmp_path)
    forged = events + [_event(4)]
    problems = verify_recorder_log(recorder.directory, forged, public_key=recorder.public_key)
    assert any("in the bundle but never recorded" in problem for problem in problems), problems


def test_a_record_edited_after_the_fact_is_caught(tmp_path):
    recorder, events = _recorded(tmp_path)
    path = recorder.directory / LOG_FILE
    lines = path.read_text().splitlines()
    record = json.loads(lines[1])
    record["entry"]["event_hash"] = "11" * 32
    lines[1] = json.dumps(record, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert any("digest does not match" in problem for problem in problems), problems
    assert any("signature does not verify" in problem for problem in problems), problems


def test_a_deleted_record_is_caught(tmp_path):
    recorder, events = _recorded(tmp_path)
    path = recorder.directory / LOG_FILE
    lines = path.read_text().splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n")
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert any("chain does not link" in problem for problem in problems), problems


def test_a_reordered_log_is_caught(tmp_path):
    recorder, events = _recorded(tmp_path)
    path = recorder.directory / LOG_FILE
    lines = path.read_text().splitlines()
    lines[0], lines[1] = lines[1], lines[0]
    path.write_text("\n".join(lines) + "\n")
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert problems, "a reordered log must not pass"


def test_the_supervisor_can_stop_the_recorder_and_the_log_is_only_a_prefix(tmp_path):
    recorder = IndependentRecorder(tmp_path / "recorder").start()
    events = [_event(1), _event(2), _event(3)]
    recorder.submit(events[0])
    recorder.stop(kill=True)
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert sum("never recorded" in problem for problem in problems) == 2, problems


def test_the_supervisor_can_rewrite_the_recorders_log_because_it_is_the_same_user(tmp_path):
    """The limit, as a test rather than a footnote."""
    recorder, events = _recorded(tmp_path)
    path = recorder.directory / LOG_FILE
    path.write_text("")  # the supervisor owns the directory and the file
    problems = verify_recorder_log(recorder.directory, events, public_key=recorder.public_key)
    assert any("never recorded" in problem for problem in problems), problems


def test_the_recorder_publishes_only_its_public_key(tmp_path):
    recorder, _events = _recorded(tmp_path)
    files = sorted(path.name for path in recorder.directory.iterdir())
    assert "recorder_public.hex" in files
    assert not any("secret" in name or "private" in name for name in files)
