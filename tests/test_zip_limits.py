"""What the browser verifier accepts in a dropped zip.

Written first (TDD). The extraction checked paths and nothing else: a zip that
declared a gigabyte, a million members or a 10,000:1 ratio was extracted into the
page's own memory before any check could run. These tests hold the limits and the
path checks together, because a bundle is both a set of paths and a set of sizes.
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys
import zipfile

import pytest

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "verify" / "verifier_runner.py"
_spec = importlib.util.spec_from_file_location("verifier_runner", MODULE_PATH)
verifier_runner = importlib.util.module_from_spec(_spec)
sys.modules["verifier_runner"] = verifier_runner
_spec.loader.exec_module(verifier_runner)

safe_extract = verifier_runner._safe_extract


def _zip(path: pathlib.Path, members: dict[str, bytes]) -> pathlib.Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return path


def _bundle(tmp_path: pathlib.Path, **extra: bytes) -> pathlib.Path:
    members = {"events.jsonl": b'{"sequence": 1}\n',
               "manifest.json": b'{"files": {}}\n',
               "provenance.json": b'{"run_id": "r"}\n'}
    members.update(extra)
    return _zip(tmp_path / "bundle.zip", members)


def test_a_normal_bundle_is_extracted(tmp_path):
    target = tmp_path / "out"
    safe_extract(_bundle(tmp_path), target)
    assert (target / "events.jsonl").read_bytes() == b'{"sequence": 1}\n'


def test_a_member_that_climbs_out_of_the_target_is_refused(tmp_path):
    with pytest.raises(ValueError, match="unsafe path"):
        safe_extract(_bundle(tmp_path, **{"../escaped.txt": b"x"}), tmp_path / "out")
    assert not (tmp_path / "escaped.txt").exists()


def test_an_absolute_member_is_refused(tmp_path):
    with pytest.raises(ValueError, match="unsafe path"):
        safe_extract(_bundle(tmp_path, **{"/etc/passwd": b"x"}), tmp_path / "out")


def test_a_member_that_unpacks_past_the_per_file_limit_is_refused(tmp_path):
    big = b"\0" * (verifier_runner.MAX_MEMBER_BYTES + 1024)
    with pytest.raises(ValueError, match="limit for one file"):
        safe_extract(_bundle(tmp_path, **{"events.bin": big}), tmp_path / "out")


def test_a_high_ratio_member_is_refused_as_a_bomb(tmp_path):
    """40 MiB of zeros compresses to a few kilobytes: the shape of a zip bomb."""
    bomb = b"\0" * (8 * 1024 * 1024)
    with pytest.raises(ValueError, match="zip bomb"):
        safe_extract(_bundle(tmp_path, **{"zeros.bin": bomb}), tmp_path / "out")


def test_too_many_members_are_refused(tmp_path):
    members = {f"part-{index}.json": b"{}" for index in range(verifier_runner.MAX_MEMBERS + 1)}
    with pytest.raises(ValueError, match="member limit"):
        safe_extract(_zip(tmp_path / "many.zip", members), tmp_path / "out")


def test_a_total_over_the_limit_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(verifier_runner, "MAX_TOTAL_BYTES", 1024)
    with pytest.raises(ValueError, match="in total"):
        safe_extract(_bundle(tmp_path, **{"a.bin": b"a" * 700, "b.bin": b"b" * 700}),
                     tmp_path / "out")


def test_an_encrypted_member_is_refused(tmp_path):
    path = tmp_path / "encrypted.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("events.jsonl", b"{}")
    raw = bytearray(path.read_bytes())
    # The flag is read from the central directory entry; the local header carries
    # it too, so both are set. Local header: flag at +6; central directory: +8.
    for marker, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        index = raw.find(marker)
        flags = int.from_bytes(raw[index + offset:index + offset + 2], "little") | 0x1
        raw[index + offset:index + offset + 2] = flags.to_bytes(2, "little")
    path.write_bytes(bytes(raw))
    with pytest.raises(ValueError, match="encrypted"):
        safe_extract(path, tmp_path / "out")


def test_a_symlink_member_is_refused(tmp_path):
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.external_attr = (0o120777 << 16)
        archive.writestr(info, "/etc/passwd")
    with pytest.raises(ValueError, match="not a file or a folder"):
        safe_extract(path, tmp_path / "out")
