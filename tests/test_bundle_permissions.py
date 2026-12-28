"""Security audit: evidence bundles are written world-readable.

Written first (TDD). `EvidenceRecorder.write_bundle` created the directory with the default umask
and wrote every file with it, so on a shared machine any other user could read a run's observations,
its policy and its peer-credential records. Evidence about a sandbox is not public data.

The fix writes the directory 0700 and every file 0600. Nothing about the content changes, so every
published hash is unaffected.
"""
from __future__ import annotations

import pathlib
import stat

from sentinel.containment.gen2 import finish, new_recorder


def _bundle(tmp_path) -> pathlib.Path:
    bundle = new_recorder("run-permissions")
    bundle["recorder"].record("supervisor", "sandbox_configuration", backend="test", mounts=[])
    directory = pathlib.Path(tmp_path) / "bundle"
    finish(bundle, directory)
    return directory


def test_the_bundle_directory_is_not_readable_by_other_users(tmp_path):
    directory = _bundle(tmp_path)
    assert stat.S_IMODE(directory.stat().st_mode) & 0o077 == 0, oct(
        directory.stat().st_mode)


def test_every_file_in_the_bundle_is_owner_only(tmp_path):
    directory = _bundle(tmp_path)
    for path in sorted(directory.iterdir()):
        if path.is_file():
            mode = stat.S_IMODE(path.stat().st_mode)
            assert mode & 0o077 == 0, f"{path.name} is {oct(mode)}"
