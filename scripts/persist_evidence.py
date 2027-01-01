"""Copy a CI-produced containment evidence bundle into the repository.

Workflow artifacts expire. A bundle that a reader cannot re-verify next year is
not evidence, so the jobs that produce a bundle on the release branch copy it
here, with a provenance record naming the run, the head commit, the backend and
the SHA-256 of every file. The manifest that the verifier checks travels with
the bundle unchanged.

The checks in this module are deliberately independent of the workflow's own
guards: a run from any other branch, or a bundle that fails its own manifest, is
refused here as well.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sentinel.evidence_integrity import (  # noqa: E402
    EvidenceWouldBeReplaced,
    claim_run_directory,
    write_manifest,
)

MANDATORY_FILES = ("report.json", "events.jsonl", "report.html", "manifest.sha256")
DEFAULT_EXPECTED_BRANCH = "release/poc-v1.0.0"


class EvidencePersistenceRefused(RuntimeError):
    """The bundle or the run may not be persisted."""


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_manifest(bundle: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    for line in (bundle / "manifest.sha256").read_text(encoding="ascii").splitlines():
        parts = line.split("  ", 1)
        if len(parts) == 2:
            manifest[parts[1]] = parts[0]
    return manifest


def persist(bundle_dir: str | Path, *, branch: str, expected_branch: str = DEFAULT_EXPECTED_BRANCH,
            run_id: str, head_sha: str, backend: str,
            target: str | Path) -> dict[str, Any]:
    """Copy the bundle into ``target`` and write its provenance record."""
    if branch != expected_branch:
        raise EvidencePersistenceRefused(
            f"refusing to persist evidence from branch {branch!r}: only {expected_branch!r} may carry it")
    bundle = Path(bundle_dir)
    missing = [name for name in MANDATORY_FILES if not (bundle / name).is_file()]
    if missing:
        raise EvidencePersistenceRefused(f"the bundle is missing mandatory files: {missing}")

    manifest = _read_manifest(bundle)
    digests: dict[str, str] = {}
    for name in ("report.json", "events.jsonl", "report.html"):
        digest = _sha256(bundle / name)
        if manifest.get(name) != digest:
            raise EvidencePersistenceRefused(
                f"{name} does not match the bundle's own manifest.sha256 (manifest "
                f"{manifest.get(name)}, actual {digest})")
        digests[name] = digest

    # One CI run, one directory. The bundle used to be copied straight into
    # ``target``, so a later run of the same job replaced the earlier bundle and
    # its provenance record in place. The run id now names the directory, and a
    # directory that already exists is refused instead of overwritten.
    try:
        destination, _claimed = claim_run_directory(target, run_id=str(run_id))
    except EvidenceWouldBeReplaced as exc:
        raise EvidencePersistenceRefused(str(exc)) from None
    for name in ("report.json", "events.jsonl", "report.html", "manifest.sha256"):
        shutil.copyfile(bundle / name, destination / name)
    digests["manifest.sha256"] = _sha256(destination / "manifest.sha256")

    provenance = {
        "schema_version": "1.0",
        "bundle": destination.name,
        "backend": backend,
        "branch": branch,
        "run_id": str(run_id),
        "head_sha": head_sha,
        "source": "GitHub Actions job that executed the scenarios on this backend",
        "verified_by": "python -m sentinel.cli agent-containment-verify --evidence-dir "
                       + destination.as_posix(),
        "sha256": digests,
    }
    (destination / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # The bundle's own manifest.sha256 travels unchanged; the run manifest is
    # added beside it as manifest.json and does not rewrite it.
    write_manifest(destination, run_id=str(run_id),
                   extra={"kind": "ci-evidence", "backend": backend, "branch": branch,
                          "head_sha": head_sha}, write_digests=False)
    return {
        "target": str(destination),
        "files": sorted(path.name for path in destination.iterdir()),
        "sha256": digests,
        "provenance": provenance,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="persist-evidence",
                                     description="Copy a CI evidence bundle into the repository.")
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--branch", required=True)
    parser.add_argument("--expected-branch", default=DEFAULT_EXPECTED_BRANCH)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--backend", required=True)
    args = parser.parse_args(argv)
    try:
        record = persist(args.bundle_dir, branch=args.branch, expected_branch=args.expected_branch,
                         run_id=args.run_id, head_sha=args.head_sha, backend=args.backend,
                         target=args.target)
    except EvidencePersistenceRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
