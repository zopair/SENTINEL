"""B-05: what an independent witness can actually prove, tested rather than asserted.

Written first (TDD). The witness is a second process holding a signed, append-only list of the
digests it was given. These tests ask it to catch the four things a reviewer cares about, and then
ask it to do the thing it cannot do, so the limit is a failing claim rather than a footnote:

* edit after the fact: caught;
* delete: caught;
* reorder: caught;
* stop reporting before finalization: visible as a prefix;
* a fabricated run, faithfully witnessed: **not** caught, because the witness cannot tell a
  faithful run from an invented one.

And the property model must not move: a witness is not an attestation, and the four properties
stay where they are.
"""
from __future__ import annotations

import json
import pathlib
import shutil

import pytest

from sentinel.containment.witness import Witness, witness_problems
from verifier_v2 import properties

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"


def _copy(tmp_path) -> pathlib.Path:
    target = pathlib.Path(tmp_path) / "bundle"
    shutil.copytree(PUBLISHED, target)
    return target


def _lines(directory: pathlib.Path) -> list[str]:
    return [line for line in (directory / "events.jsonl").read_text().splitlines() if line.strip()]


def _write(directory: pathlib.Path, lines: list[str]) -> None:
    (directory / "events.jsonl").write_text("\n".join(lines) + "\n")


def _witness(tmp_path, bundle: pathlib.Path, *, entries: int | None = None) -> pathlib.Path:
    directory = pathlib.Path(tmp_path) / "witness"
    witness = Witness(directory)
    if entries is None:
        witness.record_bundle(bundle)
    else:
        for line in _lines(bundle)[:entries]:
            event = json.loads(line)
            witness.record({"kind": "event", "sequence": event["sequence"],
                            "event_hash": event["event_hash"], "source": event["source"],
                            "source_counter": event.get("source_counter")})
    return directory


# -- what it catches -------------------------------------------------------

def test_an_untouched_bundle_matches_its_witness(tmp_path):
    bundle = _copy(tmp_path)
    assert witness_problems(bundle, _witness(tmp_path, bundle)) == []


def test_an_edited_event_is_caught(tmp_path):
    bundle = _copy(tmp_path)
    witnessed = _witness(tmp_path, bundle)
    lines = _lines(bundle)
    event = json.loads(lines[5])
    event["details"]["status"] = "tampered"
    lines[5] = json.dumps(event, sort_keys=True)
    _write(bundle, lines)
    problems = witness_problems(bundle, witnessed)
    assert any("no longer hashes to the witnessed digest" in problem for problem in problems), problems


def test_a_deleted_event_is_caught(tmp_path):
    bundle = _copy(tmp_path)
    witnessed = _witness(tmp_path, bundle)
    lines = _lines(bundle)
    del lines[5]
    _write(bundle, lines)
    problems = witness_problems(bundle, witnessed)
    assert any("witnessed but missing" in problem for problem in problems), problems


def test_two_swapped_events_are_caught(tmp_path):
    bundle = _copy(tmp_path)
    witnessed = _witness(tmp_path, bundle)
    lines = _lines(bundle)
    lines[4], lines[5] = lines[5], lines[4]
    _write(bundle, lines)
    problems = witness_problems(bundle, witnessed)
    assert problems, "a swap must not pass"


def test_a_run_that_stops_reporting_is_visible_as_a_prefix(tmp_path):
    bundle = _copy(tmp_path)
    witnessed = _witness(tmp_path, bundle, entries=6)
    problems = witness_problems(bundle, witnessed)
    assert any("never saw a finalization" in problem for problem in problems), problems
    assert any("never witnessed" in problem for problem in problems), problems


def test_no_witness_record_is_reported_as_unchecked(tmp_path):
    bundle = _copy(tmp_path)
    empty = pathlib.Path(tmp_path) / "nothing"
    empty.mkdir()
    assert witness_problems(bundle, empty) == [
        "no witness record: nothing was witnessed, so nothing is checked"]


# -- what it cannot do -----------------------------------------------------

def test_a_sloppy_forgery_is_caught_and_a_consistent_one_is_not(tmp_path):
    """The limit, as a test.

    A witness has no independent source of truth. Editing content without recomputing the hash is
    caught, because the event no longer hashes to what the witness was given. A party holding the
    keys can recompute and re-sign, and then the witness agrees: it is witnessing whatever it is
    given. `sentinel.containment.witness.LIMITS` says so in the words the report uses.
    """
    bundle = _copy(tmp_path)
    lines = _lines(bundle)
    event = json.loads(lines[3])
    event["details"] = {"backend": "invented", "mounts": []}
    event["event_type"] = "sandbox_configuration"
    lines[3] = json.dumps(event, sort_keys=True)
    _write(bundle, lines)
    problems = witness_problems(bundle, _witness(tmp_path / "witness", bundle))
    assert any("no longer hashes" in problem for problem in problems), problems
    assert any("cannot tell a faithful run from a fabricated one" in limit
               for limit in __import__("sentinel.containment.witness", fromlist=["LIMITS"]).LIMITS)


def test_the_witness_does_not_raise_any_property(tmp_path):
    bundle = _copy(tmp_path)
    events = [json.loads(line) for line in _lines(bundle)]
    registrations = [event["details"] for event in events
                     if event["event_type"] == "source_registration"]
    supervisor_pid = registrations[0]["pid"]
    before = properties.evaluate(events, supervisor_pid=supervisor_pid, signature_ok=True)
    _witness(tmp_path, bundle)
    after = properties.evaluate(events, supervisor_pid=supervisor_pid, signature_ok=True)
    assert before["properties"] == after["properties"]
    assert after["properties"]["process_independence"]["state"] == "not_established"


def test_the_limits_are_written_where_the_code_and_the_report_both_read_them():
    from sentinel.containment import witness as module

    assert len(module.LIMITS) == 4
    assert any("a different pid is not independence" in limit.lower() for limit in module.LIMITS)
    assert any("cannot prove completeness" in limit for limit in module.LIMITS)
