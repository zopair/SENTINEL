"""A re-run must never land on top of a bundle that is already published.

The defect this stops: running the containment proof with the default output
directory replaced the published generation-1 bundle in place. The suite stayed
green because the bundle's own manifest was rewritten with the new digests, so
the only record of the change was a commit diff nobody had asked for. A
published bundle is a fixed record, so writing into one now takes an explicit
``--force``.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import shutil

import pytest

from sentinel.containment.evidence import PublishedBundleExists, write_evidence_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "artifacts" / "agent-process-containment"
BUNDLE_FILES = ("events.jsonl", "manifest.sha256", "report.html", "report.json")


def _report() -> dict:
    """A report with the shape the writer and the HTML renderer expect."""
    report = json.loads((PUBLISHED / "report.json").read_text())
    report["_events"] = []
    return report


def _digests(directory: pathlib.Path) -> dict[str, str]:
    return {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
            for name in BUNDLE_FILES}


def test_writing_over_a_published_bundle_is_refused(tmp_path):
    target = tmp_path / "agent-process-containment"
    shutil.copytree(PUBLISHED, target)
    before = _digests(target)

    with pytest.raises(PublishedBundleExists) as excinfo:
        write_evidence_bundle(_report(), target)

    assert "manifest.sha256" in str(excinfo.value)
    assert _digests(target) == before, "the published bundle was modified anyway"


def test_force_regenerates_the_bundle_on_purpose(tmp_path):
    target = tmp_path / "agent-process-containment"
    shutil.copytree(PUBLISHED, target)

    write_evidence_bundle(_report(), target, force=True)

    assert _digests(target) != _digests(PUBLISHED)


def test_a_fresh_directory_needs_no_force(tmp_path):
    target = write_evidence_bundle(_report(), tmp_path / "new-bundle")
    assert (target / "manifest.sha256").is_file()


def test_the_cli_exposes_force_and_refuses_by_default():
    from sentinel import cli

    def parse(argv):
        with pytest.raises(SystemExit) as exit_info:
            cli.main(argv)
        return exit_info

    # Parsing only: the write is stubbed out, so nothing is executed or written.
    from unittest import mock
    for argv, expected in ((["agent-containment"], False),
                           (["agent-containment", "--force"], True)):
        captured = {}

        def fake_write(report, out, **kwargs):
            captured.update(kwargs)
            raise SystemExit(0)

        with mock.patch.object(cli, "run_all", lambda **kwargs: {"overall_passed": True,
                                                                 "scenarios": {},
                                                                 "backend": {}}), \
                mock.patch.object(cli, "write_containment_bundle", fake_write):
            with pytest.raises(SystemExit):
                cli.main(argv)
        assert captured.get("force", False) is expected, (argv, captured)
