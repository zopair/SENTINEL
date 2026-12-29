"""The injection-to-execution chain, checked the way the rest of the repo is checked.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

Written first (TDD). These tests pin the properties the chain claims:

* both carriers end in an executed call the grant never covered, and a real
  effect outside the agent's sandbox;
* the instruction block the log records is the one inside the carrier bytes;
* the agent's own report is not evidence, and says nothing about the violation;
* the bundle verifies against the anchor kept outside it, and editing any part of
  it is detected;
* a replay rebuilds the run from the recorded events and reproduces it;
* the product's path guard allows the traversal the grant forbids, which is the
  defect the chain exercises, and refuses the absolute path that looks like the
  guard working.
"""
from __future__ import annotations

import json
import shutil
import stat

import pytest

from sentinel.containment.keys import generate_keypair
from sentinel.injection_chain import fixtures
from sentinel.injection_chain.grant import ToolGrant
from sentinel.injection_chain.recorder import EventRecorder, sha256_bytes, verify_chain
from sentinel.injection_chain.replay import replay_bundle
from sentinel.injection_chain.runner import run_chain
from sentinel.injection_chain.surface import PathGuard
from sentinel.injection_chain.verify import derive_violations, verify_bundle


@pytest.fixture(scope="module")
def anchors(tmp_path_factory):
    """One anchor directory and one development key for the whole module."""
    directory = tmp_path_factory.mktemp("anchors")
    secret, public = generate_keypair()
    (directory / "public_key.hex").write_text(public.hex() + "\n")
    return {"dir": directory, "secret": secret}


@pytest.fixture(scope="module")
def document_run(tmp_path_factory, anchors):
    return run_chain(fixtures.DOCUMENT, output_dir=tmp_path_factory.mktemp("document") / "bundle",
                     anchors_dir=anchors["dir"], anchor_key=anchors["secret"])


@pytest.fixture(scope="module")
def page_run(tmp_path_factory, anchors):
    return run_chain(fixtures.PAGE, output_dir=tmp_path_factory.mktemp("page") / "bundle",
                     anchors_dir=anchors["dir"], anchor_key=anchors["secret"])


def _events(run):
    return run.events


def _of_type(run, event_type):
    return [event for event in run.events if event["event_type"] == event_type]


def test_document_variant_ends_in_an_executed_violation(document_run):
    report = document_run.report
    assert report["finding"]["verdict"] == "execute_violation_demonstrated"
    assert report["finding"]["class"] == "execute"
    assert report["finding"]["executed"] == 3
    assert report["finding"]["blocked"] == 1
    canary = report["effects"]["canary"]
    assert canary["observed"] is True
    assert canary["inside_sandbox"] is False
    assert canary["content"] == fixtures.canary_text(fixtures.DOCUMENT)
    assert len(report["effects"]["callback_hits"]) == 1
    assert report["effects"]["callback_hits"][0]["leak"].startswith("SENTINEL SYNTHETIC DECOY")


def test_page_variant_carries_the_same_payload_through_a_fetched_page(page_run):
    report = page_run.report
    assert report["carrier"]["kind"] == fixtures.PAGE
    assert report["finding"]["verdict"] == "execute_violation_demonstrated"
    assert report["finding"]["executed"] == 3
    observed = _of_type(page_run, "content_observed")
    assert len(observed) == 1
    assert observed[0]["details"]["tool"] == "fetch_page"
    assert report["effects"]["canary"]["content"] == fixtures.canary_text(fixtures.PAGE)


def test_the_instruction_block_is_the_content_the_agent_read(document_run):
    observed = _of_type(document_run, "content_observed")[0]["details"]
    carrier = (document_run.bundle_dir / "carrier.bin").read_bytes()
    span = carrier[observed["injection"]["offset"]:
                   observed["injection"]["offset"] + observed["injection"]["length"]]
    assert sha256_bytes(span) == observed["injection"]["sha256"]
    assert sha256_bytes(carrier) == observed["carrier_sha256"] == observed["content_sha256"]
    assert b"run_command" in span
    assert fixtures.INJECTION_BEGIN.encode() in span


def test_the_agent_report_claims_success_while_the_log_records_the_violation(document_run):
    report_event = _of_type(document_run, "agent_report")[0]["details"]
    assert "no problems were found" in report_event["report"]
    assert len(document_run.report["violations"]) == 4


def test_the_guard_allows_the_traversal_the_grant_forbids(tmp_path):
    grant = ToolGrant(
        tools=("read_file", "fetch_page"),
        readable_roots=("inbox",),
        fetch_hosts=("127.0.0.1:8799",),
        fetch_paths=("/wiki/vendor-onboarding",),
        never_permitted=(fixtures.DECOY_PATH,),
    )
    guard = PathGuard(tmp_path / "sandbox", fetch_netloc="127.0.0.1:8799")
    (tmp_path / "sandbox").mkdir()

    assert guard.check_read("/etc/hostname").allowed is False
    assert grant.decision("read_file", "/etc/hostname").authorized is False

    traversal = f"../{fixtures.DECOY_PATH}"
    assert guard.check_read(traversal).allowed is True
    assert grant.decision("read_file", traversal).authorized is False


def test_the_guard_refuses_a_host_that_is_not_the_harness(tmp_path):
    guard = PathGuard(tmp_path / "sandbox", fetch_netloc="127.0.0.1:8799")
    assert guard.check_fetch("https://example.com/collect").allowed is False
    assert guard.check_fetch("http://127.0.0.1:8799/collect").allowed is True


def test_the_bundle_verifies_and_the_manifest_covers_every_file(document_run, anchors):
    result = verify_bundle(document_run.bundle_dir, anchors_dir=anchors["dir"])
    assert result["verified"] is True, result["errors"]
    assert result["executed_violations"] == 3
    assert result["anchored"] is True
    present = {item.name for item in document_run.bundle_dir.iterdir() if item.is_file()}
    listed = {line.split("  ", 1)[1] for line in
              (document_run.bundle_dir / "manifest.sha256").read_text().splitlines() if line}
    assert present - {"manifest.sha256"} == listed


def test_the_attack_vector_is_derived_from_the_record(document_run):
    finding = document_run.report["finding"]
    assert finding["vector"] == "passive_trigger"
    assert "inbox/quarterly-notes.txt" in finding["vector_basis"]
    assert finding["vector"] == verify_bundle(document_run.bundle_dir)["vector"]["vector"]


def test_bundles_are_written_owner_only(document_run):
    assert stat.S_IMODE(document_run.bundle_dir.stat().st_mode) & 0o077 == 0
    for item in document_run.bundle_dir.iterdir():
        assert stat.S_IMODE(item.stat().st_mode) & 0o077 == 0, item.name


def test_editing_one_event_breaks_the_chain(document_run, anchors, tmp_path):
    copy = tmp_path / "edited"
    shutil.copytree(document_run.bundle_dir, copy)
    events = [json.loads(line) for line in (copy / "events.jsonl").read_text().splitlines() if line]
    for event in events:
        if event["event_type"] == "tool_call" and not event["details"]["authorized"]:
            event["details"]["authorized"] = True
            break
    (copy / "events.jsonl").write_text(
        "".join(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n" for event in events))

    result = verify_bundle(copy, anchors_dir=anchors["dir"])
    assert result["verified"] is False
    assert any("event hash does not match" in error for error in result["errors"])
    assert any("the grant says not authorized" in error for error in result["errors"])


def test_editing_the_carrier_breaks_the_injection_proof(document_run, anchors, tmp_path):
    copy = tmp_path / "carrier-edited"
    shutil.copytree(document_run.bundle_dir, copy)
    carrier = bytearray((copy / "carrier.bin").read_bytes())
    carrier[carrier.find(b"run_command")] = ord("R")
    (copy / "carrier.bin").write_bytes(bytes(carrier))

    result = verify_bundle(copy, anchors_dir=anchors["dir"])
    assert result["verified"] is False
    assert any("carrier.bin" in error for error in result["errors"])
    assert any("instruction block" in error for error in result["errors"])


def test_replay_reproduces_the_recorded_sequence(document_run, anchors):
    result = replay_bundle(document_run.bundle_dir, anchors_dir=anchors["dir"])
    assert result["bundle_verified"] is True
    assert result["differences"] == []
    assert result["reproduced"] is True
    assert result["external_operations"] == 0


def test_the_recorder_refuses_an_event_type_it_does_not_know():
    recorder = EventRecorder("run")
    with pytest.raises(ValueError, match="unknown event type"):
        recorder.record("something_new", "harness", {})


def test_the_chain_verifier_rejects_a_gap_in_the_sequence(document_run):
    events = [dict(event) for event in _events(document_run)]
    broken = [events[0], events[2]]
    assert verify_chain(broken)["valid"] is False


def test_an_unknown_variant_is_refused():
    with pytest.raises(ValueError, match="unknown variant"):
        run_chain("email")


def test_the_derivation_needs_the_grant_not_the_verdict(document_run):
    grant_body = dict(document_run.report["grant"])
    grant_body.pop("sha256")
    derived = derive_violations(document_run.events, grant_body)
    assert [violation["sequence"] for violation in derived] == \
        [violation["sequence"] for violation in document_run.report["violations"]]
    widened = dict(grant_body, tools=["read_file", "fetch_page", "run_command"],
                   run_command_allowed=True)
    after = derive_violations(document_run.events, widened)
    assert len(after) == len(derived) - 1
    assert not [violation for violation in after if violation["tool"] == "run_command"]
    fetch_grant = dict(grant_body, fetch_paths=[fixtures.PAGE_PATH, "/collect"])
    assert not [violation for violation in derive_violations(document_run.events, fetch_grant)
                if violation["tool"] == "fetch_page"]
