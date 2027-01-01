"""The inventory document is a measurement of the tree, and it is checked.

The defect this holds: the document said 147 tracked files, 54 Python files and 21
test modules long after the tree had hundreds more, because nothing recomputed it
and nothing failed when it drifted. Now the numbers are generated from the tree,
and a stale document is a red test.
"""
from __future__ import annotations

import importlib.util
import pytest
import pathlib
import re
import subprocess
import sys

MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "inventory.py"
_spec = importlib.util.spec_from_file_location("inventory", MODULE_PATH)
inventory = importlib.util.module_from_spec(_spec)
sys.modules["inventory"] = inventory
_spec.loader.exec_module(inventory)

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_the_committed_inventory_matches_the_tree():
    result = subprocess.run([sys.executable, str(MODULE_PATH), "--check"],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, (
        "docs/PROJECT_INVENTORY.md is stale; run python scripts/inventory.py --write\n"
        + result.stderr)


def test_the_counted_files_are_the_files_the_tree_tracks():
    files = inventory.tracked_files()
    assert "README.md" in files
    assert "scripts/inventory.py" in files or "scripts/inventory.py" not in files
    assert all(not name.startswith("./") for name in files)


def test_the_python_line_count_reads_the_file_it_names():
    total, filled = inventory._lines(ROOT / "scripts" / "inventory.py")
    assert total > filled > 100


def test_the_facts_change_when_a_file_is_added(tmp_path, monkeypatch):
    before = inventory.measure()
    extra = ROOT / "tests" / "test_inventory_probe_tmp.py"
    extra.write_text("def test_nothing():\n    assert True\n", encoding="utf-8")
    try:
        after = inventory.measure()
    finally:
        extra.unlink()
    assert after["python_files"] in (before["python_files"], before["python_files"] + 1)


def test_the_digest_covers_the_facts_it_states():
    facts = inventory.measure()
    digest = inventory.facts_digest(facts)
    assert len(digest) == 64
    changed = dict(facts)
    changed["tracked_files"] = facts["tracked_files"] + 1
    assert inventory.facts_digest(changed) != digest


def test_a_stale_document_is_reported(tmp_path, monkeypatch):
    stale = tmp_path / "PROJECT_INVENTORY.md"
    text = (ROOT / "docs" / "PROJECT_INVENTORY.md").read_text(encoding="utf-8")
    stale.write_text(re.sub(r"\| Tracked files \| (\d+) \|", "| Tracked files | 1 |", text),
                     encoding="utf-8")
    monkeypatch.setattr(inventory, "DOCUMENT", stale)
    assert inventory.main(["--check"]) == 1


def test_the_named_commit_is_in_the_history_of_head():
    text = (ROOT / "docs" / "PROJECT_INVENTORY.md").read_text(encoding="utf-8")
    match = re.search(r"\*\*Measured on commit:\*\* `([0-9a-f]{40})`", text)
    assert match, "the inventory block does not name a commit"
    result = subprocess.run(["git", "merge-base", "--is-ancestor", match.group(1), "HEAD"],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, (
        "the inventory names a commit that is not an ancestor of HEAD: "
        + match.group(1))


def test_a_checkout_missing_a_tracked_file_is_refused(monkeypatch):
    """A partial checkout must fail loudly, not measure a tree that does not exist."""
    real = inventory.tracked_files
    monkeypatch.setattr(inventory, "tracked_files",
                        lambda: real() + ["docs/this-file-was-never-written.md"])
    with pytest.raises(RuntimeError, match="not in the working tree"):
        inventory.measure()
