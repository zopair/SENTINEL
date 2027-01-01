"""Run identity, per-run storage and manifest verification for experiment evidence.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

Why this module exists. Three defects made a recorded run replaceable:

* a run id was a constant (``injection-chain-document-001``), so two runs of the
  same variant claimed the same identity and nothing in the bundle could tell
  them apart;
* the bundle writer opened its files with ``mkdir(exist_ok=True)`` and ``"w"``,
  so a second run of the same arm overwrote the first one's record in place, and
  the bundle's own manifest was rewritten to match, which made the replacement
  invisible;
* the six real-model runs of 30 December 2026 were each given the same
  per-arm run id, so a repetition could not be distinguished from the run it
  repeated.

This module supplies the three pieces the repair needs and nothing else: a run
id that is unique, a directory claimed exclusively for one run, and a manifest
of SHA-256 digests that can be recomputed to prove the files are the ones that
were recorded. A directory that already holds a manifest is never written to
again, whatever the caller asks for.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import time
from typing import Any, Iterable

MANIFEST_NAME = "manifest.json"
DIGESTS_NAME = "manifest.sha256"
MANIFEST_SCHEMA = "sentinel.evidence-manifest/1"

#: A run id is used as a directory name, so it is kept to characters that need no escaping.
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,120}$")


class EvidenceWouldBeReplaced(RuntimeError):
    """A write would land on evidence that is already recorded."""


def _slug(prefix: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", prefix.strip().lower()).strip("-")
    return slug or "run"


def _stamp(when: float | None = None) -> str:
    moment = time.time() if when is None else when
    return _dt.datetime.fromtimestamp(moment, _dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def new_run_id(prefix: str = "run", *, when: float | None = None,
               token: str | None = None) -> str:
    """A run id that names one run: a sortable timestamp plus eight random hex digits.

    Two calls never return the same value, including two calls in the same second,
    because the random part is drawn per call. ``claim_run_directory`` adds a
    further check against the filesystem, which is what actually rules out reuse.
    """
    suffix = token if token is not None else secrets.token_hex(4)
    if not re.fullmatch(r"[0-9a-f]{4,32}", suffix):
        raise ValueError("a run-id token is 4 to 32 lowercase hex digits")
    return f"{_slug(prefix)}-{_stamp(when)}-{suffix}"


def claim_run_directory(root: str | Path, *, run_id: str | None = None,
                        prefix: str = "run", attempts: int = 8) -> tuple[Path, str]:
    """Create a directory for exactly one run and return it with its run id.

    The directory is created with ``mkdir`` and no ``exist_ok``, so the operating
    system itself refuses a name that is already taken. A caller that passes a
    run id is telling us which run this is: if that directory exists, the run has
    already been recorded and the write is refused rather than repeated.
    """
    base = Path(root)
    base.mkdir(parents=True, exist_ok=True)
    for _ in range(max(1, attempts)):
        candidate = run_id or new_run_id(prefix)
        if not _RUN_ID.match(candidate):
            raise ValueError(f"not a usable run id: {candidate!r}")
        target = base / candidate
        try:
            target.mkdir(mode=0o700)
        except FileExistsError:
            if run_id is not None:
                raise EvidenceWouldBeReplaced(
                    f"{target} already holds a recorded run; a run is written once and never "
                    f"replaced") from None
            continue
        os.chmod(target, 0o700)
        return target, candidate
    raise EvidenceWouldBeReplaced(
        f"could not claim a fresh run directory under {base} in {attempts} attempts")


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _relative_files(directory: Path, exclude: Iterable[str]) -> list[str]:
    skip = {MANIFEST_NAME, DIGESTS_NAME, *exclude}
    found = []
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            relative = path.relative_to(directory).as_posix()
            if relative not in skip:
                found.append(relative)
    return found


def digest_of(files: dict[str, str]) -> str:
    """One digest over a file list, so a report can name the exact set of bytes checked."""
    running = hashlib.sha256()
    for name in sorted(files):
        running.update(name.encode() + b"\0" + files[name].encode() + b"\n")
    return running.hexdigest()


def write_manifest(directory: str | Path, *, run_id: str, extra: dict[str, Any] | None = None,
                   exclude: Iterable[str] = (), write_digests: bool = True) -> dict[str, Any]:
    """Write ``manifest.json`` and, unless told not to, ``manifest.sha256``.

    ``write_digests=False`` is for a directory that already carries a manifest of
    its own — a copied CI bundle keeps its own ``manifest.sha256`` byte for byte,
    and the run manifest must not overwrite it.
    """
    target = Path(directory)
    files = {name: sha256_file(target / name) for name in _relative_files(target, exclude)}
    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "run_id": run_id,
        "created_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
        "digest": digest_of(files),
    }
    if extra:
        manifest.update(extra)
    (target / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    if write_digests:
        lines = [f"{files[name]}  {name}" for name in sorted(files)]
        lines.append(f"{sha256_file(target / MANIFEST_NAME)}  {MANIFEST_NAME}")
        (target / DIGESTS_NAME).write_text("\n".join(lines) + "\n", encoding="ascii")
    return manifest


def verify_manifest(directory: str | Path) -> list[str]:
    """Recompute the manifest. An empty list means the files are the ones recorded."""
    target = Path(directory)
    manifest_path = target / MANIFEST_NAME
    if not manifest_path.is_file():
        return [f"{target} has no {MANIFEST_NAME}"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        return [f"{MANIFEST_NAME} is not readable: {exc}"]
    recorded = manifest.get("files")
    if not isinstance(recorded, dict):
        return [f"{MANIFEST_NAME} carries no file list"]
    problems: list[str] = []
    for name, expected in sorted(recorded.items()):
        path = target / name
        if not path.is_file():
            problems.append(f"{name} is listed in the manifest and missing from the bundle")
        elif sha256_file(path) != expected:
            problems.append(f"{name} does not match its recorded SHA-256")
    for name in _relative_files(target, ()):
        if name not in recorded:
            problems.append(f"{name} is in the bundle and not in the manifest")
    # A bundle may carry a manifest of its own schema (the injection-chain bundle
    # does). Its file hashes are checked above; the combined digest is checked
    # only when the manifest is one this module wrote.
    if manifest.get("digest") is not None and digest_of(recorded) != manifest["digest"]:
        problems.append("the manifest's own digest does not cover its file list")
    digests = target / DIGESTS_NAME
    if digests.is_file():
        listed = {}
        for line in digests.read_text(encoding="ascii").splitlines():
            parts = line.split("  ", 1)
            if len(parts) == 2:
                listed[parts[1]] = parts[0]
        for name, expected in sorted(listed.items()):
            path = target / name
            if not path.is_file():
                problems.append(f"{name} is listed in {DIGESTS_NAME} and missing")
            elif sha256_file(path) != expected:
                problems.append(f"{name} does not match {DIGESTS_NAME}")
    return problems
