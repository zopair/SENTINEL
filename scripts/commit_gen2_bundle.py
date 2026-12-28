"""Place a generation-2 bundle in a branch checkout, with the run recorded.

The bundle is written by the run itself. This script only adds the facts a
reviewer needs to find the run again (the CI run id, its URL and the head SHA)
to `provenance.json`, recomputes `manifest.json` so the bundle stays internally
consistent, and copies it to the target path in a checkout of the branch.

It never edits an existing bundle in place and never touches generation-1
evidence. Replacing a bundle that is already there is refused unless the caller
passes --force, so a job that forgets to ask still cannot overwrite a published
reference.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil


def _sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--backend", required=True)
    parser.add_argument("--force", action="store_true",
                        help="replace an existing bundle; only for one that was never published")
    parser.add_argument("--if-absent", action="store_true",
                        help="leave an existing bundle untouched: the first published bundle for "
                             "a backend is the fixed reference and is never replaced")
    args = parser.parse_args(argv)

    source = pathlib.Path(args.bundle_dir)
    target = pathlib.Path(args.target)
    if not (source / "manifest.json").is_file():
        raise SystemExit(f"{source} is not a generation-2 bundle")

    if args.if_absent and target.is_dir():
        print(f"{target} already holds the reference bundle; leaving it untouched")
        return 0

    if target.exists() and not args.force:
        print(f"refusing to replace {target}: an existing bundle is a fixed reference. "
              f"Pass --force only for a bundle that was never published.")
        return 2

    staging = target.parent / (target.name + ".staging")
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(source, staging)

    provenance_path = staging / "provenance.json"
    provenance = json.loads(provenance_path.read_text())
    provenance.update({
        "ci_run_id": args.run_id,
        "ci_run_url": args.run_url,
        "head_sha": args.head_sha,
        "backend": args.backend,
    })
    provenance_path.write_text(json.dumps(provenance, sort_keys=True, indent=2) + "\n")

    manifest_path = staging / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["files"] = {name: _sha256(staging / name)
                         for name in sorted(manifest.get("files", {}))
                         if (staging / name).is_file()}
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")

    if target.exists():
        shutil.rmtree(target)
    shutil.move(str(staging), str(target))
    print(f"placed {target} ({len(manifest['files'])} files) from run {args.run_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
