"""Phase D: the log itself, and the monitor that catches a split view.

The log is a file of entries, the head is a signed statement about the tree those entries
make, and the monitor is the only thing that can catch a log telling two observers two
different stories.
"""
from __future__ import annotations

import json
import pathlib
import shutil

from sentinel.containment.keys import generate_keypair, key_id_for
from scripts.anchor_log import append_to_log, head_for, read_log
from scripts.monitor_log import compare_heads
from verifier_v2.verify import verify_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "artifacts" / "gen2-observations" / "agent-process-containment-bubblewrap"
STAMP = "2026-12-27T16:00:00Z"


def _bundle(tmp_path: pathlib.Path, name: str, source: pathlib.Path | None = None) -> pathlib.Path:
    target = tmp_path / name
    shutil.copytree(source or BUNDLE, target)
    return target


SECOND = ROOT / "artifacts" / "gen2" / "agent-process-containment"


def _trust(bundle: pathlib.Path) -> tuple[bytes, bytes]:
    trust = json.loads((bundle / "provenance.json").read_text())["trust_anchors"]
    return bytes.fromhex(trust["supervisor"]), bytes.fromhex(trust["policy"])


def test_two_appends_make_a_log_a_head_and_an_anchor_each(tmp_path):
    secret, public = generate_keypair()
    log = tmp_path / "anchors" / "log.jsonl"
    first = _bundle(tmp_path, "first")
    second = _bundle(tmp_path, "second", SECOND)
    anchor_one = append_to_log(first, log, log_id="test-log", timestamp=STAMP,
                               secret=secret, key_id=key_id_for(public))
    anchor_two = append_to_log(second, log, log_id="test-log", timestamp=STAMP,
                               secret=secret, key_id=key_id_for(public))

    entries = read_log(log)
    assert len(entries) == 2, entries
    assert anchor_one["inclusion"]["leaf_index"] == 0
    assert anchor_two["inclusion"]["leaf_index"] == 1
    assert anchor_two["tree_head"]["tree_size"] == 2

    # The first bundle is the 2.1 observation bundle, whose read claim is unobserved (B-01);
    # the second is a 2.0 bundle, which makes no such claim.
    for bundle, anchor, expected in ((first, anchor_one, "not_proven"),
                                     (second, anchor_two, "proven")):
        supervisor, policy = _trust(bundle)
        report = verify_bundle(bundle, supervisor_public_key=supervisor,
                               activation_public_key=supervisor, policy_public_key=policy,
                               anchor_public_key=public, anchor=anchor)
        assert report["anchored"] is True, report.get("anchor_problems")
        assert report["verdict"] == expected, report


def test_the_same_bundle_is_recorded_once(tmp_path):
    secret, public = generate_keypair()
    log = tmp_path / "anchors" / "log.jsonl"
    bundle = _bundle(tmp_path, "same")
    first = append_to_log(bundle, log, log_id="test-log", timestamp=STAMP,
                          secret=secret, key_id=key_id_for(public))
    second = append_to_log(bundle, log, log_id="test-log", timestamp=STAMP,
                           secret=secret, key_id=key_id_for(public))
    assert len(read_log(log)) == 1
    assert first["inclusion"]["leaf_index"] == second["inclusion"]["leaf_index"] == 0


def test_the_head_matches_the_log_it_was_taken_from(tmp_path):
    secret, public = generate_keypair()
    log = tmp_path / "anchors" / "log.jsonl"
    append_to_log(_bundle(tmp_path, "only"), log, log_id="test-log", timestamp=STAMP,
                  secret=secret, key_id=key_id_for(public))
    head = head_for(log, log_id="test-log", timestamp=STAMP, secret=secret,
                    key_id=key_id_for(public))
    assert head["tree_size"] == 1
    assert head["log_id"] == "test-log"
    assert head["signature"]


def test_the_monitor_catches_a_log_that_rewrote_an_entry(tmp_path):
    secret, public = generate_keypair()
    log = tmp_path / "anchors" / "log.jsonl"
    append_to_log(_bundle(tmp_path, "one"), log, log_id="test-log", timestamp=STAMP,
                  secret=secret, key_id=key_id_for(public))
    append_to_log(_bundle(tmp_path, "two"), log, log_id="test-log", timestamp=STAMP,
                  secret=secret, key_id=key_id_for(public))
    honest_head = head_for(log, log_id="test-log", timestamp=STAMP, secret=secret,
                           key_id=key_id_for(public))
    assert compare_heads(log, honest_head)["split_view"] is False

    lines = log.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["manifest_sha256"] = "ab" * 32
    lines[0] = json.dumps(entry, sort_keys=True)
    log.write_text("\n".join(lines) + "\n")
    assert compare_heads(log, honest_head)["split_view"] is True
