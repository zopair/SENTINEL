"""Prove that a backend's containment failure is exactly the expected one.

The Docker daemon without ``userns-remap`` cannot give the sandbox a separate
user namespace. That is a property of the daemon configuration, not a defect in
the containment code, and the eight scenarios are expected to fail on exactly
that criterion and on nothing else.

This module turns that expectation into a machine-checked statement instead of a
non-blocking job or ``continue-on-error``:

1. the scenarios are really executed on the named backend;
2. the evidence bundle is written and then verified by the independent verifier,
   which rebuilds the criteria and the verdict from the recorded events;
3. every scenario must FAIL, and the set of failed criteria must be exactly the
   expected set, in every scenario;
4. any additional failure, any missing scenario, any missing expected failure,
   any integrity error, and any unexpected pass makes the check fail.

The strict criteria themselves are untouched: nothing here waives a criterion or
softens a verdict. A bundle that passes outright is rejected too, because then
the expected failure did not happen and the claim would be untested.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Iterable

from .evidence import (
    BUNDLE_FILES,
    REQUIRED_SCENARIOS,
    verify_evidence_bundle,
    write_evidence_bundle,
)

# The one criterion rootful Docker without userns-remap cannot satisfy.
EXPECTED_DOCKER_NO_REMAP_CRITERIA = frozenset({"separate_user_namespace"})


def _as_sorted(values: Iterable[str]) -> list[str]:
    return sorted(str(value) for value in values)


def assess(verification: dict[str, Any], *,
           expected_criteria: frozenset[str] = EXPECTED_DOCKER_NO_REMAP_CRITERIA,
           expected_scenarios: Iterable[str] = REQUIRED_SCENARIOS) -> dict[str, Any]:
    """Decide whether a verifier result shows exactly the expected failure."""
    expected_criteria = frozenset(expected_criteria)
    if not expected_criteria:
        raise ValueError("an expected-failure check needs at least one expected criterion")
    expected_scenarios = tuple(expected_scenarios)

    problems: list[str] = []
    integrity_verified = bool(verification.get("integrity_verified"))
    errors = list(verification.get("errors") or [])
    if not integrity_verified:
        problems.append("the verifier did not confirm the bundle's integrity")
    for error in errors:
        problems.append(f"verifier error: {error}")

    rebuilt = verification.get("rebuilt") or {}
    scenarios = rebuilt.get("scenarios") or {}
    observed = set(scenarios)
    missing_scenarios = _as_sorted(set(expected_scenarios) - observed)
    unexpected_scenarios = _as_sorted(observed - set(expected_scenarios))
    if missing_scenarios:
        problems.append(f"the expected scenarios are missing: {missing_scenarios}")
    if unexpected_scenarios:
        problems.append(f"unexpected scenarios are present: {unexpected_scenarios}")

    unexpected_passes: list[str] = []
    unexpected_failures: dict[str, list[str]] = {}
    missing_failures: dict[str, list[str]] = {}
    for name in sorted(observed & set(expected_scenarios)):
        entry = scenarios.get(name) or {}
        failed = frozenset(str(item) for item in entry.get("failed_criteria") or [])
        if not failed:
            unexpected_passes.append(name)
            problems.append(f"scenario {name} passed; the expected failure did not happen")
            continue
        extra = failed - expected_criteria
        absent = expected_criteria - failed
        if extra:
            unexpected_failures[name] = _as_sorted(extra)
            problems.append(f"scenario {name} failed for unexpected reasons: {_as_sorted(extra)}")
        if absent:
            missing_failures[name] = _as_sorted(absent)
            problems.append(f"scenario {name} did not fail on: {_as_sorted(absent)}")

    return {
        "expected_failure_verified": not problems,
        "expected_criteria": _as_sorted(expected_criteria),
        "expected_scenarios": list(expected_scenarios),
        "scenarios": sorted(observed),
        "integrity_verified": integrity_verified,
        "unexpected_passes": unexpected_passes,
        "unexpected_failures": unexpected_failures,
        "missing_failures": missing_failures,
        "missing_scenarios": missing_scenarios,
        "unexpected_scenarios": unexpected_scenarios,
        "problems": problems,
    }


def _bundle_digests(directory: str | Path) -> dict[str, str]:
    target = Path(directory)
    digests: dict[str, str] = {}
    for name in BUNDLE_FILES:
        path = target / name
        if path.is_file():
            digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def run_expected_failure(*, backend: str = "docker", output_dir: str | Path,
                         expected_criteria: frozenset[str] = EXPECTED_DOCKER_NO_REMAP_CRITERIA,
                         run_id: str = "sentinel-agent-containment-expected-failure",
                         gen2_dir: str | Path | None = None,
                         gen2_schema_version: str = "2.0",
                         force: bool = False) -> dict[str, Any]:
    """Execute the scenarios, verify the bundle, and assess the failure shape.

    ``gen2_dir`` also writes a signed generation-2 bundle. It is a separate
    artefact from the generation-1 bundle: the by-design failure is a fact about
    the run's criteria, and it stays visible in both.
    """
    from .harness import cleanup, run_all

    report = run_all(preferred_backend=backend, run_id_prefix=run_id,
                     gen2_dir=str(gen2_dir) if gen2_dir else None,
                     gen2_schema_version=gen2_schema_version)
    try:
        write_evidence_bundle(report, output_dir, force=force)
        verification = verify_evidence_bundle(output_dir)
        result = assess(verification, expected_criteria=expected_criteria)
        result["backend"] = (report.get("backend") or {}).get("backend")
        result["overall_passed"] = bool(report.get("overall_passed"))
        result["checked_event_records"] = verification.get("checked_event_records", 0)
        result["bundle_sha256"] = _bundle_digests(output_dir)
        result["evidence_directory"] = str(output_dir)
        return result
    finally:
        cleanup(report)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-expected-failure",
        description="Run the containment scenarios and prove the failure is exactly the expected one.",
    )
    parser.add_argument("--backend", default="docker", choices=("docker", "podman", "bubblewrap"))
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--expect", action="append", default=None,
                        help="Criterion that must fail in every scenario (repeatable).")
    parser.add_argument("--run-id", default="sentinel-agent-containment-expected-failure")
    parser.add_argument("--force", action="store_true",
                        help="regenerate into a directory that already holds a published bundle")
    parser.add_argument("--gen2-output-dir", default=None,
                        help="also write a signed generation-2 evidence bundle here")
    parser.add_argument("--gen2-schema-version", choices=("2.0", "2.1"), default="2.1",
                        help="schema for the generation-2 bundle: 2.1 records reads and "
                             "secret uses as observations")
    args = parser.parse_args(argv)

    expected = frozenset(args.expect) if args.expect else EXPECTED_DOCKER_NO_REMAP_CRITERIA
    result = run_expected_failure(backend=args.backend, output_dir=args.output_dir,
                                  expected_criteria=expected, run_id=args.run_id,
                                  gen2_dir=args.gen2_output_dir,
                                  gen2_schema_version=args.gen2_schema_version,
                                  force=args.force)
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["expected_failure_verified"]:
        print("EXPECTED-FAILURE CHECK FAILED: the observed failure is not exactly the expected one.",
              file=sys.stderr)
        return 1
    print("Expected failure confirmed: every scenario ran, the verifier rejected it, and the only "
          "failed criteria are " + ", ".join(result["expected_criteria"]) + ".")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
