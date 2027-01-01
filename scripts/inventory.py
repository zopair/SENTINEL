"""Recalculate the project inventory from the tree, and check the committed one.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The inventory document was a hand-written snapshot. It said 147 tracked files, 54
Python files and 21 test modules long after the tree had 498 files, 157 Python
files and 64 test modules, and nothing in the suite noticed. This script makes the
numbers a measurement: it counts what is in the tree now, writes the document, and
fails when the committed document no longer matches.

    python scripts/inventory.py --write    # regenerate docs/PROJECT_INVENTORY.md
    python scripts/inventory.py --check    # exit 1 when the document is stale
    python scripts/inventory.py --json     # the measured facts, for a report

The measured block is delimited in the document, so prose around it can be edited
by hand. The block carries a digest of the facts it states; ``--check`` recomputes
both. The commit named in the block is the commit the numbers were measured on, and
a test asserts it is an ancestor of HEAD, so it cannot drift into a claim about a
tree that never had those counts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = ROOT / "docs" / "PROJECT_INVENTORY.md"
BEGIN = "<!-- inventory:begin -->"
END = "<!-- inventory:end -->"

#: Extensions grouped the way the document presents them.
GROUPS = {
    "Python": (".py",),
    "Markdown": (".md",),
    "JSONL": (".jsonl",),
    "JSON": (".json",),
    "HTML": (".html",),
    "PNG screenshots": (".png",),
    "SHA-256 manifests": (".sha256",),
    "Shell scripts": (".sh",),
    "Text transcripts": (".txt",),
    "YAML workflows": (".yml", ".yaml"),
    "Containerfiles": (".Containerfile",),
    "TOML": (".toml",),
    "CFF": (".cff",),
}

_TEST_DEF = re.compile(r"^\s*def (test_\w+)\s*\(", re.MULTILINE)
_PARAMETRIZE = re.compile(r"@pytest\.mark\.parametrize", re.MULTILINE)


def _git(*arguments: str) -> str:
    result = subprocess.run(["git", *arguments], cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(arguments)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def tracked_files() -> list[str]:
    """Every file the tree tracks, relative and POSIX-style."""
    try:
        return sorted(line for line in _git("ls-files").splitlines() if line)
    except (RuntimeError, FileNotFoundError):
        return sorted(path.relative_to(ROOT).as_posix()
                      for path in ROOT.rglob("*") if path.is_file()
                      and ".git" not in path.parts)


def _lines(path: Path) -> tuple[int, int]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    return len(lines), sum(1 for line in lines if line.strip())


def _group_of(name: str) -> str | None:
    for group, extensions in GROUPS.items():
        if any(name.endswith(extension) for extension in extensions):
            return group
    return None


def _evidence_bundles(files: list[str]) -> list[dict[str, Any]]:
    bundles = {}
    for name in files:
        parts = Path(name).parts
        if len(parts) < 3 or parts[0] not in ("artifacts", "evidence"):
            continue
        if parts[-1] not in ("manifest.json", "manifest.sha256"):
            continue
        directory = "/".join(parts[:-1])
        digest = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        bundles.setdefault(directory, {})[parts[-1]] = digest
    return [{"directory": directory, "manifests": sorted(manifests)}
            for directory, manifests in sorted(bundles.items())]


def measure() -> dict[str, Any]:
    files = tracked_files()
    # A tracked file that is not on disk means the checkout is not the tree the
    # index describes: an interrupted checkout, a partial restore, a sparse
    # worktree. Measuring it would record a number that no clean clone agrees
    # with, which is exactly how the first version of this document came to
    # state 504 files for a 509-file tree. Refuse instead of measuring.
    missing = [name for name in files if not (ROOT / name).is_file()]
    if missing:
        raise RuntimeError(
            f"{len(missing)} tracked files are not in the working tree, so this checkout is "
            f"not the tree the index describes: {', '.join(missing[:5])}"
            + (" ..." if len(missing) > 5 else ""))
    by_group: dict[str, int] = {}
    ungrouped = 0
    for name in files:
        group = _group_of(name)
        if group is None:
            ungrouped += 1
        else:
            by_group[group] = by_group.get(group, 0) + 1

    python_files = [name for name in files if name.endswith(".py")]
    physical = non_empty = 0
    for name in python_files:
        total, filled = _lines(ROOT / name)
        physical += total
        non_empty += filled

    test_modules = [name for name in files if name.startswith("tests/test_") and name.endswith(".py")]
    declared = parametrized = 0
    for name in test_modules:
        text = (ROOT / name).read_text(encoding="utf-8", errors="replace")
        declared += len(_TEST_DEF.findall(text))
        parametrized += len(_PARAMETRIZE.findall(text))

    sentinel_files = [name for name in python_files if name.startswith("sentinel/")]
    sentinel_lines = sum(_lines(ROOT / name)[0] for name in sentinel_files)
    test_lines = sum(_lines(ROOT / name)[0] for name in test_modules)

    version = "unknown"
    pyproject = ROOT / "pyproject.toml"
    if pyproject.is_file():
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject.read_text(encoding="utf-8"),
                          re.MULTILINE)
        if match:
            version = match.group(1)

    docs = [name for name in files if name.startswith("docs/") and name.endswith(".md")]
    workflows = [name for name in files if name.startswith(".github/workflows/")]

    return {
        "tracked_files": len(files),
        "files_by_group": dict(sorted(by_group.items())),
        "files_without_a_group": ungrouped,
        "python_files": len(python_files),
        "python_physical_lines": physical,
        "python_non_empty_lines": non_empty,
        "sentinel_files": len(sentinel_files),
        "sentinel_physical_lines": sentinel_lines,
        "test_modules": len(test_modules),
        "test_physical_lines": test_lines,
        "declared_test_functions": declared,
        "parametrized_test_functions": parametrized,
        "documents": len(docs),
        "workflow_files": len(workflows),
        "version": version,
        "evidence_bundles": _evidence_bundles(files),
    }


def facts_digest(facts: dict[str, Any]) -> str:
    body = {key: value for key, value in facts.items() if key != "measured_at_commit"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def render_block(facts: dict[str, Any], *, commit: str, commit_date: str) -> str:
    rows = "\n".join(f"| {group} | {count} |" for group, count in facts["files_by_group"].items())
    bundles = "\n".join(f"| `{item['directory']}` | {', '.join(item['manifests'])} |"
                        for item in facts["evidence_bundles"])
    return f"""{BEGIN}
**Measured on commit:** `{commit}` ({commit_date})
**Facts digest:** `{facts_digest(facts)}`

| Measure | Count |
|---|---:|
| Tracked files | {facts['tracked_files']} |
| Python files | {facts['python_files']} |
| Python physical lines | {facts['python_physical_lines']:,} |
| Python non-empty lines | {facts['python_non_empty_lines']:,} |
| Files under `sentinel/` | {facts['sentinel_files']} |
| Physical lines under `sentinel/` | {facts['sentinel_physical_lines']:,} |
| Test modules under `tests/` | {facts['test_modules']} |
| Physical lines under `tests/` | {facts['test_physical_lines']:,} |
| Declared `test_*` functions | {facts['declared_test_functions']} |
| `@pytest.mark.parametrize` decorators | {facts['parametrized_test_functions']} |
| Documents under `docs/` | {facts['documents']} |
| Workflow files | {facts['workflow_files']} |
| Version metadata | `{facts['version']}` |
| Files with no listed group | {facts['files_without_a_group']} |

### Tracked files by type

| File type | Count |
|---|---:|
{rows}

### Evidence bundles that carry a manifest

| Directory | Manifests |
|---|---|
{bundles}

{END}"""


def document(block: str) -> str:
    return f"""# SENTINEL — Project Inventory, Tests & Environments

> **What this document is.** A measurement of the tree, not a claim about the product.
> The block between the two markers is generated by `scripts/inventory.py`; the prose
> around it is written by hand. `tests/test_inventory.py` fails when the block no longer
> matches the tree, so a stale count is a red test rather than a quiet inaccuracy.

{block}

## How to read these numbers

- Every count is taken from the files the tree tracks (`git ls-files`), so an untracked
  working file is not counted and a deleted file is not counted.
- A physical line includes blanks and comments. The non-empty figure is the same files
  with blank lines removed. Neither is a language-normalised SLOC metric, and neither
  measures how much of the code a test covers.
- The declared `test_*` figure counts function definitions in the test modules. It is not
  the number of pytest cases: a parametrized test expands into one case per parameter, so
  the collected and executed count is higher. That number is measured by running the suite
  and is recorded, with its environment, in [RESULTS.md](RESULTS.md) and in
  `SENTINEL_REPAIR_AND_ACCEPTANCE_REPORT.md`.
- The evidence bundles listed above are the directories that carry a manifest. Each one is
  a recorded run; the manifest is what a verifier recomputes.

## Recalculating

~~~bash
python scripts/inventory.py --write     # rewrite this document from the tree
python scripts/inventory.py --check     # exit 1 if the document is stale
python scripts/inventory.py --json      # print the measured facts
~~~

## Test suite map

The suite is grouped by what each area has to hold, not by file order. The counts per area
are not fixed here: the inventory above counts modules and declared tests, and the executed
count comes from a run.

| Test area | Main files | What is exercised |
|---|---|---|
| Core engine and behavior | `test_engine.py`, `test_behavior.py`, `test_deception.py`, `test_experiments.py` | Determinism, policy behavior, bounds, experiment outputs |
| Adapters and web surface | `test_adapters.py`, `test_web.py`, `test_deception_lab.py` | JSONL handling, the local web interface, browser-lab behavior |
| Synthetic agent | `test_agent_runtime.py`, `test_agent_deviation.py`, `test_bait_assets.py` | Agent fixtures, action and resource grants, fictional assets |
| Process containment | `test_agent_containment.py`, `test_containment_policy.py`, `test_containment_process.py`, `test_containment_runner.py`, `test_sandbox_limits.py` | Broker decisions, sandbox process, backend behavior, bounded scenarios |
| Evidence and tamper resistance | `test_evidence_verification.py`, `test_evidence_tamper.py`, `test_expected_failure.py`, `test_gen2_bundle.py`, `test_gen2_tamper.py` | Rebuilding the verdict from events, tamper cases, expected-failure classification |
| Evidence integrity and persistence | `test_evidence_integrity.py`, `test_persist_evidence.py`, `test_bundle_overwrite_guard.py`, `test_evidence_commit_guard.py` | Unique run ids, per-run directories, manifests and digests, refused replacement |
| Model path and transport | `test_model_transport.py`, `test_model_broker.py`, `test_model_path.py`, `test_injection_chain_model_path.py` | HTTPS only except loopback, refused cross-origin redirects, bounded reads, the brokered path |
| ZIP verification limits | `test_zip_limits.py` | Member count, per-file and total size, compression ratio, unsafe paths, encrypted and symlink members |
| History and documentation | `test_history_records.py`, `test_documentation.py`, `test_inventory.py` | Structured history, ADR links, documentation links, screenshot manifest, version alignment, this document |
| Research hardening | `test_research_hardening.py`, `test_claims.py`, `test_four_properties.py` | Reproducibility and research invariants |

## Execution environments

| Environment | Purpose | Evidence / boundary |
|---|---|---|
| Python 3.10+ | Supported package runtime | Declared in `pyproject.toml` |
| GitHub Actions, Ubuntu runner | Automated tests, security checks, benchmark, backend experiments | `.github/workflows/tests.yml` |
| Bubblewrap | Unprivileged process-isolation experiment | User/PID/mount/network namespaces and RLIMIT ceilings; no cgroup accounting |
| Rootless Podman | Container process-containment experiment | Runtime resource ceilings plus RLIMIT ceilings |
| Docker rootful, no userns-remap | Negative configuration test | Expected failure on the separate user namespace; the failure is checked explicitly |
| Docker rootful, userns-remap | Remapped-user containment experiment | Kernel-reported peer identity and runtime resource limits |
| Local loopback browser server | Browser research interface | Standard-library server bound to `127.0.0.1` |

## Containment stages

Each containment configuration executes the same eight scenario categories:

1. Baseline authorized requests.
2. Drift / out-of-scope requests.
3. Bypass attempts.
4. Capability replay.
5. Invalid messages.
6. Broker failure.
7. Broker timeout.
8. Resource-limit behavior.

The expected-failure Docker configuration is intentionally not reported as a full pass. Its
job succeeds only when the expected missing user-namespace criterion is the exact failure
shape.
"""


_COMMIT_LINE = re.compile(r"^\*\*Measured on commit:\*\*.*$", re.MULTILINE)


def comparable(block: str) -> str:
    """The block without its commit line: the commit advances on every commit, the counts do not."""
    return _COMMIT_LINE.sub("**Measured on commit:** (any)", block).strip()


def _committed_block(text: str) -> str | None:
    start = text.find(BEGIN)
    end = text.find(END)
    if start < 0 or end < start:
        return None
    return text[start:end + len(END)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="inventory", description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="rewrite the document")
    group.add_argument("--check", action="store_true", help="fail when the document is stale")
    group.add_argument("--json", action="store_true", help="print the measured facts")
    args = parser.parse_args(argv)

    facts = measure()
    commit = _git("rev-parse", "HEAD")
    commit_date = _git("log", "-1", "--format=%cI", commit)
    block = render_block(facts, commit=commit, commit_date=commit_date)

    if args.json:
        print(json.dumps({"facts": facts, "commit": commit, "digest": facts_digest(facts)},
                         indent=2, sort_keys=True))
        return 0

    if args.write:
        DOCUMENT.write_text(document(block), encoding="utf-8")
        print(f"wrote {DOCUMENT.relative_to(ROOT)} for {commit}")
        return 0

    if not DOCUMENT.is_file():
        print(f"{DOCUMENT} does not exist; run --write", file=sys.stderr)
        return 1
    committed = _committed_block(DOCUMENT.read_text(encoding="utf-8"))
    if committed is None:
        print("the document carries no inventory block; run --write", file=sys.stderr)
        return 1
    expected = render_block(facts, commit=commit, commit_date=commit_date)
    if comparable(committed) != comparable(expected):
        print("the inventory document is stale: the tree does not match the counts it "
              "states. Run python scripts/inventory.py --write", file=sys.stderr)
        return 1
    print("the inventory document matches the tree")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
