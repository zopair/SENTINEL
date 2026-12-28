"""Documentation is checked like code, so it cannot drift away from the repository.

Written first (TDD). These tests pin the documentation contract:

* every document under docs/ is listed in DOCUMENTATION_INDEX.md;
* every relative markdown link in the entry documents resolves to a real file;
* the CHANGELOG, CITATION.cff and README agree on the version;
* the history records validate, and every decision record points at an ADR that exists;
* every screenshot entry names a real file, the page URL, the capture time and what it proves;
* no document claims certification or accreditation.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"

VALIDATOR = ROOT / "scripts" / "validate_history.py"
_spec = importlib.util.spec_from_file_location("validate_history", VALIDATOR)
validate_history = importlib.util.module_from_spec(_spec)
sys.modules["validate_history"] = validate_history
_spec.loader.exec_module(validate_history)

REQUIRED_DOCUMENTS = [
    "docs/OVERVIEW_NON_TECHNICAL.md",
    "docs/ENTERPRISE_TECHNICAL.md",
    "docs/PROJECT_TIMELINE.md",
    "docs/DOCUMENTATION_INDEX.md",
    "docs/WHAT_IT_PROVES.md",
    "docs/AGENT_PROCESS_CONTAINMENT.md",
    "docs/history/schema.md",
    "docs/history/execution_history.jsonl",
    "docs/history/incident_history.jsonl",
    "docs/history/decision_history.jsonl",
    "docs/history/screenshots/manifest.json",
    "CHANGELOG.md",
    "CITATION.cff",
    "LICENSE",
    "README.md",
]

LINK_DOCUMENTS = [
    "README.md",
    "docs/DOCUMENTATION_INDEX.md",
    "docs/ENTERPRISE_TECHNICAL.md",
    "docs/OVERVIEW_NON_TECHNICAL.md",
    "docs/PROJECT_TIMELINE.md",
]

LINK = re.compile(r"\[[^\]]*\]\(([^)#]+)(?:#[^)]*)?\)")

FORBIDDEN = ("is certified", "accreditation achieved", "production-ready security control",
             "certified secure")


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_every_required_document_exists():
    missing = [name for name in REQUIRED_DOCUMENTS if not (ROOT / name).is_file()]
    assert not missing, f"missing documents: {missing}"


def test_every_document_is_listed_in_the_index():
    index = _read("docs/DOCUMENTATION_INDEX.md")
    unlisted = []
    for path in sorted(DOCS.rglob("*.md")):
        relative = path.relative_to(DOCS).as_posix()
        if relative == "DOCUMENTATION_INDEX.md":
            continue
        if relative not in index:
            unlisted.append(relative)
    assert not unlisted, f"documents missing from the index: {unlisted}"


def test_relative_links_resolve():
    broken = []
    for document in LINK_DOCUMENTS:
        base = (ROOT / document).parent
        for target in LINK.findall(_read(document)):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if not (base / target).exists():
                broken.append(f"{document} -> {target}")
    assert not broken, f"broken relative links: {broken}"


def _normalise_version(value: str) -> str:
    """1.0.0-rc.1, 1.0.0rc1 and 1.0.0.RC1 are the same release candidate."""
    return re.sub(r"[^0-9a-z]", "", value.lower())


def test_the_version_agrees_everywhere():
    citation = _read("CITATION.cff")
    version = re.search(r"^version:\s*(\S+)\s*$", citation, re.MULTILINE)
    assert version, "CITATION.cff has no version field"
    value = version.group(1)
    assert value in _read("CHANGELOG.md"), f"CHANGELOG.md does not mention {value}"
    assert value in _read("README.md"), f"README.md status line does not mention {value}"
    packaged = re.search(r'^version\s*=\s*"([^"]+)"\s*$', _read("pyproject.toml"), re.MULTILINE)
    assert packaged, "pyproject.toml has no version field"
    assert _normalise_version(packaged.group(1)) == _normalise_version(value), (
        f"pyproject.toml says {packaged.group(1)!r} while CITATION.cff says {value!r}")


def test_resource_ceiling_claims_are_split_by_backend():
    """C-10 is a cgroup control on the container backends and an RLIMIT control on bubblewrap."""
    text = _read("docs/ENTERPRISE_TECHNICAL.md")
    assert "C-10b" in text, "the RLIMIT control row is missing"
    assert "no cgroup accounting" in text.lower(), "the bubblewrap limitation is not stated"
    assert "does **not** exist on bubblewrap" in text, "the cgroup row does not exclude bubblewrap"
    assert "RLIMIT" in text and "cgroup" in text, "both mechanisms must be named"


def test_the_copyright_holder_is_named():
    """The holder is named once in Latin and once in Arabic, the form docs/legal/ uses."""
    holder = "ALY HUSSEIN ZOPAIR (علي حسين زبير)"
    assert f"Copyright (c) 2026 {holder}" in _read("LICENSE"), "LICENSE does not name the holder"
    assert f"- name: \"{holder}\"" in _read("CITATION.cff"), "CITATION.cff does not name the holder"
    assert holder in _read("README.md"), "README.md does not name the holder"
    assert holder in _read("COPYRIGHT.md"), "COPYRIGHT.md does not name the holder"


def test_the_holder_name_is_never_printed_twice():
    """The doubled form put the Latin name inside the parentheses meant for the Arabic one.

    It appeared in LICENSE, CITATION.cff, README.md and docs/HISTORY_BOOK.md until the ownership
    correction. The pattern is assembled from two pieces so this test cannot satisfy itself.
    """
    doubled = "زبير " + "ALY HUSSEIN ZOPAIR"
    suffixes = {".md", ".cff", ".toml", ".html", ".py", ".json", ".jsonl", ".csv", ".yml", ".yaml", ".txt"}
    offenders = []
    for path in sorted(ROOT.rglob("*")):
        if ".git" in path.parts or not path.is_file():
            continue
        if path.name != "LICENSE" and path.suffix not in suffixes:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if doubled in text:
            offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"the holder's name is printed twice in: {offenders}"


def test_no_document_claims_certification():
    offenders = []
    for path in sorted(DOCS.rglob("*.md")) + [ROOT / "README.md", ROOT / "CHANGELOG.md"]:
        text = path.read_text(encoding="utf-8").lower()
        for phrase in FORBIDDEN:
            if phrase in text:
                offenders.append(f"{path.relative_to(ROOT)}: {phrase}")
    assert not offenders, f"certification claims found: {offenders}"


def test_the_history_records_validate():
    result = validate_history.validate_directory(DOCS / "history")
    assert result["valid"] is True, result["errors"]
    assert result["counts"]["execution_history.jsonl"] > 0


def test_every_decision_points_at_a_real_adr():
    missing = []
    for line in _read("docs/history/decision_history.jsonl").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        adr = record.get("adr")
        if adr and not (ROOT / adr).is_file():
            missing.append(f"{record['record_id']}: {adr}")
    assert not missing, f"decision records without an ADR file: {missing}"


def test_every_screenshot_entry_is_complete_and_real():
    manifest = json.loads(_read("docs/history/screenshots/manifest.json"))
    captures = manifest.get("captures") or []
    assert captures, "the screenshot manifest is empty"
    problems = []
    for entry in captures:
        for field in ("file", "url", "captured_at", "belongs_to", "proves", "does_not_prove"):
            if not entry.get(field):
                problems.append(f"{entry.get('file', '?')}: missing {field}")
        captured = entry.get("captured_at", "")
        if captured and captured != "Not Available" and not re.match(
                r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)$", captured):
            problems.append(f"{entry.get('file', '?')}: captured_at needs an explicit offset")
        file = entry.get("file")
        if file and not (ROOT / file).is_file():
            problems.append(f"{file}: the image is not in the repository")
    assert not problems, problems


def test_uncapturable_pages_are_recorded_not_faked():
    manifest = json.loads(_read("docs/history/screenshots/manifest.json"))
    for entry in manifest.get("not_captured") or []:
        assert entry.get("what"), "a not-captured entry must say what it was"
        assert entry.get("reason"), "a not-captured entry must give the reason"
        assert not entry.get("file"), "a not-captured entry must not name an image file"
