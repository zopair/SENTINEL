"""The workflows are held to the rules they claim to follow.

Two rules, both of which the repository states in prose and neither of which was
checked: every action is pinned to a commit SHA, so a moved tag cannot change what
runs; and a published version tag is never reused, so one tag keeps naming one
tree. A third check follows the same logic for the container tags: each published
image carries a tag derived from the commit.
"""
from __future__ import annotations

import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)\s*(?:#\s*(\S+))?\s*$", re.MULTILINE)
PINNED = re.compile(r"^[0-9a-f]{40}$")


def _text(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def test_every_action_is_pinned_to_a_commit():
    unpinned = []
    for workflow in WORKFLOWS:
        for action, comment in USES.findall(_text(workflow)):
            if action.startswith("./") or action.startswith("docker://"):
                continue
            name, _, ref = action.partition("@")
            if not PINNED.match(ref):
                unpinned.append(f"{workflow.name}: {name}@{ref}")
    assert not unpinned, "actions that can move under a run: " + ", ".join(unpinned)


def test_every_pinned_action_names_the_version_it_is():
    """A bare SHA is unreadable; the comment is what lets a person review the pin."""
    missing = []
    for workflow in WORKFLOWS:
        for action, comment in USES.findall(_text(workflow)):
            if not action.startswith(("actions/", "docker/")):
                continue
            if not comment:
                missing.append(f"{workflow.name}: {action}")
    assert not missing, "pinned actions with no version comment: " + ", ".join(missing)


@pytest.mark.parametrize("workflow", ["container.yml", "mcp-image.yml"])
def test_a_version_tag_is_guarded_before_it_is_pushed(workflow):
    text = _text(ROOT / ".github" / "workflows" / workflow)
    assert "Refuse to reuse" in text, f"{workflow} does not guard a published version tag"
    assert "docker manifest inspect" in text, f"{workflow} has no existence check"
    # The guard has to run before anything is published, not after it.
    guard = text.index("Refuse to reuse")
    # Where the image actually leaves the runner, not where the prose mentions it.
    publishers = [index for marker in ("docker/build-push-action@", "Push the image",
                                       "docker push")
                  for index in [text.find(marker)] if index >= 0]
    assert publishers, f"{workflow} has no publish step to compare the guard against"
    assert guard < min(publishers), f"{workflow} guards the tag after it publishes"


@pytest.mark.parametrize("workflow", ["container.yml", "mcp-image.yml"])
def test_each_published_image_carries_a_commit_tag(workflow):
    text = _text(ROOT / ".github" / "workflows" / workflow)
    assert "sha-${GITHUB_SHA}" in text or "type=sha" in text, workflow


@pytest.mark.parametrize("workflow", ["container.yml", "mcp-image.yml"])
def test_each_published_image_records_its_digest(workflow):
    text = _text(ROOT / ".github" / "workflows" / workflow)
    assert "digest" in text, f"{workflow} publishes an image without recording its digest"
