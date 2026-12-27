"""Merkle arithmetic for the anchoring log, written for the first verifier.

Deliberately not shared with ``verifier_v2``: two implementations of one specification, so a
mistake in either shows up as a disagreement. The tree is built level by level here rather
than by recursive splitting, which is a different way to reach the same root.
"""
from __future__ import annotations

import hashlib


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + bytes(data)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + bytes(left) + bytes(right)).digest()


def _levels(leaves: list[bytes]) -> list[list[bytes]]:
    """Every level of the tree, bottom up, carrying odd nodes forward unchanged."""
    if not leaves:
        raise ValueError("an empty tree has no levels")
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        nxt = [node_hash(current[i], current[i + 1]) for i in range(0, len(current) - 1, 2)]
        if len(current) % 2:
            nxt.append(current[-1])
        levels.append(nxt)
    return levels


def root_hash(leaves: list[bytes]) -> bytes:
    return _levels(leaves)[-1][0]


def inclusion_path(leaves: list[bytes], index: int) -> list[bytes]:
    if not 0 <= index < len(leaves):
        raise ValueError("the leaf is not in the tree")
    path: list[bytes] = []
    position = index
    for level in _levels(leaves)[:-1]:
        sibling = position - 1 if position % 2 else position + 1
        if sibling < len(level):
            path.append(level[sibling])
        position //= 2
    return path


def verify_inclusion(leaf: bytes, index: int, tree_size: int, path: list[bytes],
                     root: bytes) -> bool:
    """Rebuild the root from the leaf and its path, in the order the path is given."""
    if tree_size < 1 or not 0 <= index < tree_size:
        return False
    node = leaf
    position = index
    last = tree_size - 1
    for sibling in path:
        if last == 0:
            return False
        if position % 2 == 1 or position == last:
            node = node_hash(sibling, node)
            while position % 2 == 0 and position != 0:
                position //= 2
                last //= 2
        else:
            node = node_hash(node, sibling)
        position //= 2
        last //= 2
    return last == 0 and node == root
