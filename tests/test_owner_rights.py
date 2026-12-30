"""The owner's rights are checked like the evidence is: by a test that fails loudly.

These tests exist so the ownership record cannot quietly rot. They fail if a registered asset
path disappears from the repository, if the owner's name is removed from a legal document, if
the register and its JSON form disagree, if the fingerprint stops matching the declaration, or
if the authorised-use notice stops being identical wherever it appears.
"""
from __future__ import annotations

import csv
import hashlib
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
LEGAL = ROOT / "docs" / "legal"
DECLARATION = LEGAL / "OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md"
CSV_REGISTER = LEGAL / "OWNER_ASSET_REGISTER.csv"
JSON_REGISTER = LEGAL / "OWNER_ASSET_REGISTER.json"
FINGERPRINT = LEGAL / "OWNER_DECLARATION_FINGERPRINT.txt"
OWNER = "ALY HUSSEIN ZOPAIR"
CONTACT = "alyzopairaly@gmail.com"

LEGAL_DOCUMENTS = sorted(LEGAL.glob("*.md"))

NOTICE_PARAGRAPHS = [
    "SENTINEL is an original intellectual property project owned by and attributed to:",
    "No person or organization may claim ownership of the project's original intellectual property "
    "or represent itself as its owner without documented legal authorization.",
    "Any use, commercial deployment, redistribution, licensing, or incorporation of the project "
    "must comply with the applicable license and any additional permissions legally required.",
    "For commercial licensing, partnership, or any use requiring separate authorization, contact "
    "and obtain written authorization from the original rights holder.",
    "The licence in force is the proprietary licence in LICENSE, all rights reserved.",
]


def _csv_rows() -> list[dict]:
    with CSV_REGISTER.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _flatten(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace(">", " ").replace("*", " ")).strip()


def test_every_registered_asset_path_exists():
    missing = []
    for row in _csv_rows():
        for path in row["Actual Repository Path"].split("; "):
            if not (ROOT / path).exists():
                missing.append(f"{row['Asset ID']}: {path}")
    assert not missing, f"registered assets missing from the repository: {missing}"


def test_the_register_and_its_json_form_agree():
    rows = _csv_rows()
    data = json.loads(JSON_REGISTER.read_text(encoding="utf-8"))
    assert data["claimant"] == OWNER
    assert [r["Asset ID"] for r in rows] == [a["asset_id"] for a in data["assets"]]
    for row, asset in zip(rows, data["assets"]):
        assert row["Actual Repository Path"].split("; ") == asset["paths"], row["Asset ID"]
        assert asset["ownership_claimant"] == OWNER


def test_every_legal_document_names_the_owner():
    offenders = [p.name for p in LEGAL_DOCUMENTS if OWNER not in p.read_text(encoding="utf-8")]
    assert not offenders, f"legal documents without the owner's name: {offenders}"


def test_every_ownership_document_carries_a_version_and_a_date():
    controlled = [p for p in LEGAL_DOCUMENTS if p.name != "OWNER_RIGHTS_CHANGELOG.md"]
    offenders = [p.name for p in controlled
                 if "**Document control:** version" not in p.read_text(encoding="utf-8")]
    assert not offenders, f"documents without version and date: {offenders}"


def test_the_fingerprint_matches_the_declaration():
    digest = hashlib.sha256(DECLARATION.read_bytes()).hexdigest()
    recorded = re.search(r"^SHA-256:\s+([0-9a-f]{64})$", FINGERPRINT.read_text(encoding="utf-8"),
                         re.MULTILINE)
    assert recorded, "the fingerprint file has no SHA-256 line"
    assert recorded.group(1) == digest, "the declaration changed and the fingerprint did not"


def test_the_notice_is_identical_wherever_it_appears():
    documents = {
        "README.md": (ROOT / "README.md").read_text(encoding="utf-8"),
        "declaration": DECLARATION.read_text(encoding="utf-8"),
        "index.html": (ROOT / "index.html").read_text(encoding="utf-8"),
    }
    for name, text in documents.items():
        flat = _flatten(text)
        for paragraph in NOTICE_PARAGRAPHS:
            assert _flatten(paragraph) in flat, f"{name}: the notice paragraph is missing or reworded: {paragraph[:40]}"
        assert CONTACT in text, f"{name}: the commercial contact is missing"


def test_the_licence_in_force_is_stated_consistently():
    """The licence in force is proprietary from 2026-12-29, and the three files must agree.

    This test asserted MIT until the licence changed, and failed on main from that commit on.
    It now checks what the repository claims, so it cannot pass while the files disagree.
    """
    licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "PROPRIETARY LICENSE" in licence
    assert "ALL RIGHTS RESERVED" in licence
    assert 'license = "LicenseRef-Proprietary"' in \
        (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "license: LicenseRef-Proprietary" in \
        (ROOT / "CITATION.cff").read_text(encoding="utf-8")


def test_the_declaration_reserves_rights_and_states_severability():
    text = _flatten(DECLARATION.read_text(encoding="utf-8"))
    for phrase in ("All rights not expressly granted are reserved",
                   "Silence is not a waiver",
                   "Severability",
                   "not a retroactive restriction",
                   "AI assistants as tools"):
        assert phrase in text, phrase
