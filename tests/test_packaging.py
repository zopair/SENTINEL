import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_independent_verifier_is_installed_with_the_project():
    """verifier_v2 must be importable where pytest does not put the repository root
    on sys.path. A package that imports only when the working directory is on
    sys.path is not installed; CI proved it, failing to collect
    tests/test_verifier_v2.py with ModuleNotFoundError on every Phase B run.
    """
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    block = re.search(r"include\s*=\s*\[(.*?)\]", text, re.S)
    assert block, "the setuptools packages.find.include list is missing"
    patterns = re.findall(r'"([^"]+)"', block.group(1))
    assert any(
        p.startswith("verifier_v2") for p in patterns
    ), f"verifier_v2 is not in the installed packages: {patterns}"
