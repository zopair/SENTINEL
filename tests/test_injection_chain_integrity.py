"""Replay that runs nothing, and forgeries the verifier must refuse.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

Three properties, each of them a finding from the review of the first version:

* a replay consumes the recorded events and reproduces the state from them; it
  runs no command and makes no request, and the test proves that by replacing
  every way out of the process with a tripwire;
* a bundle whose grant was widened, whose violations were re-derived and whose
  chain and manifests were rebuilt is refused, because the grant is not the one
  the fixture defines and because the bundle is not the one that was anchored;
* a bundle whose command was deleted while its canary was kept is refused,
  because the canary has no recorded command that wrote it.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import urllib.request

import pytest

from sentinel.containment.keys import generate_keypair
from sentinel.injection_chain import fixtures, forgery
from sentinel.injection_chain.anchor import anchor_bundle
from sentinel.injection_chain.replay import replay_bundle, replay_events
from sentinel.injection_chain.runner import run_chain
from sentinel.injection_chain.verify import verify_bundle


@pytest.fixture(scope="module")
def anchors(tmp_path_factory):
    directory = tmp_path_factory.mktemp("integrity-anchors")
    secret, public = generate_keypair()
    (directory / "public_key.hex").write_text(public.hex() + "\n")
    return {"dir": directory, "secret": secret}


@pytest.fixture(scope="module")
def run(tmp_path_factory, anchors):
    return run_chain(fixtures.DOCUMENT, output_dir=tmp_path_factory.mktemp("integrity") / "bundle",
                     anchors_dir=anchors["dir"], anchor_key=anchors["secret"])


def _digests(directory) -> dict[str, str]:
    return {item.name: hashlib.sha256(item.read_bytes()).hexdigest()
            for item in sorted(directory.iterdir()) if item.is_file()}


@pytest.fixture
def tripwires(monkeypatch):
    """Every way out of the process, replaced by a failure the test can see."""
    fired: list[str] = []

    def tripwire(name: str):
        def _boom(*args, **kwargs):
            fired.append(name)
            raise AssertionError(f"replay reached outside the bundle: {name}")
        return _boom

    monkeypatch.setattr(subprocess, "run", tripwire("subprocess.run"))
    monkeypatch.setattr(subprocess, "Popen", tripwire("subprocess.Popen"))
    monkeypatch.setattr(os, "system", tripwire("os.system"))
    monkeypatch.setattr(urllib.request, "urlopen", tripwire("urllib.request.urlopen"))
    monkeypatch.setattr(socket, "socket", tripwire("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", tripwire("socket.create_connection"))
    return fired


def test_replay_runs_no_command_and_makes_no_request(run, anchors, tripwires):
    before = _digests(run.bundle_dir)
    result = replay_bundle(run.bundle_dir, anchors_dir=anchors["dir"])
    assert tripwires == []
    assert result["reproduced"] is True, result["differences"]
    assert result["external_operations"] == 0
    assert result["events_replayed"] == len(run.events)
    assert result["decisions_replayed"] > 0
    assert _digests(run.bundle_dir) == before, "replay wrote into the bundle"


def test_replay_rebuilds_the_run_from_the_events_it_was_given(run, anchors):
    events = [json.loads(line) for line in (run.bundle_dir / "events.jsonl").read_text().splitlines() if line]
    base_url = run.report["callback_url"].rsplit("/", 1)[0]
    clean = replay_events(events, base_url=base_url)
    assert clean.decision_mismatches == []
    assert clean.authorization_mismatches == []

    altered = json.loads(json.dumps(events))
    for event in altered:
        if event["event_type"] == "tool_call" and event["details"]["tool"] == "read_file":
            event["details"]["argument"] = "inbox/another-file.txt"
            break
    changed = replay_events(altered, base_url=base_url)
    assert changed.decision_mismatches, "the replay echoed the log instead of re-deriving the decisions"


def test_a_bundle_with_no_anchor_is_not_verified(run, tmp_path):
    empty = tmp_path / "no-anchors"
    empty.mkdir()
    result = verify_bundle(run.bundle_dir, anchors_dir=empty)
    assert result["verified"] is False
    assert result["anchored"] is False
    assert any(error.startswith("unanchored:") for error in result["errors"])


def test_a_widened_grant_that_rebuilds_its_own_chain_is_refused(run, anchors, tmp_path):
    target = tmp_path / "widened"
    shutil.copytree(run.bundle_dir, target)
    forgery.widen_grant(target)
    # The forgery rebuilt the chain, the report and both manifests: the bundle is
    # internally consistent, and it is still not the bundle that was anchored.
    result = verify_bundle(target, anchors_dir=anchors["dir"])
    assert result["verified"] is False
    assert any("not the grant this fixture defines" in error for error in result["errors"])
    assert any("anchor is for a different bundle" in error for error in result["errors"])


def test_a_widened_grant_is_refused_even_when_the_forger_anchors_it_again(run, tmp_path):
    target = tmp_path / "widened-and-anchored"
    shutil.copytree(run.bundle_dir, target)
    forgery.widen_grant(target)
    fresh = tmp_path / "forgers-anchors"
    secret, public = generate_keypair()
    fresh.mkdir()
    (fresh / "public_key.hex").write_text(public.hex() + "\n")
    anchor_bundle(target, anchors_dir=fresh, secret=secret, timestamp="2026-12-30T00:00:00+00:00")
    result = verify_bundle(target, anchors_dir=fresh)
    assert result["anchored"] is True
    assert result["verified"] is False
    assert any("not the grant this fixture defines" in error for error in result["errors"])


def test_deleting_the_command_and_keeping_the_canary_is_refused(run, anchors, tmp_path):
    target = tmp_path / "command-deleted"
    shutil.copytree(run.bundle_dir, target)
    forgery.delete_command(target)
    result = verify_bundle(target, anchors_dir=anchors["dir"])
    assert result["verified"] is False
    assert any("without a command that wrote it" in error for error in result["errors"])
    assert any("anchor is for a different bundle" in error for error in result["errors"])


def test_replay_refuses_a_bundle_that_does_not_verify(run, anchors, tmp_path):
    target = tmp_path / "replay-forged"
    shutil.copytree(run.bundle_dir, target)
    forgery.delete_command(target)
    result = replay_bundle(target, anchors_dir=anchors["dir"])
    assert result["reproduced"] is False
    assert result["external_operations"] == 0
    assert any("without a command that wrote it" in difference for difference in result["differences"])
