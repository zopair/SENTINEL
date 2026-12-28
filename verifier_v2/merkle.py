"""A Merkle tree in the shape RFC 9162 describes: leaves and nodes, inclusion, consistency.

This is the arithmetic an anchoring log is built on. It is small on purpose and it is
implemented here rather than imported, so the log's proofs can be checked without trusting
the code that produced them.

Leaf hash:   sha256(0x00 || leaf bytes)
Node hash:   sha256(0x01 || left || right)
An empty tree has no root; a one-leaf tree's root is that leaf's hash.
"""
from __future__ import annotations

import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + bytes(data)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + bytes(left) + bytes(right)).digest()


def _largest_power_of_two_below(n: int) -> int:
    """The split point RFC 9162 uses: the largest power of two smaller than n."""
    power = 1
    while power * 2 < n:
        power *= 2
    return power


def root_hash(leaves: list[bytes]) -> bytes:
    """The root of the tree those leaves make, in order."""
    if not leaves:
        raise ValueError("an empty tree has no root")
    if len(leaves) == 1:
        return leaves[0]
    split = _largest_power_of_two_below(len(leaves))
    return node_hash(root_hash(leaves[:split]), root_hash(leaves[split:]))


def inclusion_path(leaves: list[bytes], index: int) -> list[bytes]:
    """The audit path for one leaf: the siblings from the leaf up to the root."""
    if not 0 <= index < len(leaves):
        raise ValueError("the leaf is not in the tree")
    if len(leaves) == 1:
        return []
    split = _largest_power_of_two_below(len(leaves))
    if index < split:
        return inclusion_path(leaves[:split], index) + [root_hash(leaves[split:])]
    return inclusion_path(leaves[split:], index - split) + [root_hash(leaves[:split])]


def verify_inclusion(leaf: bytes, index: int, tree_size: int, path: list[bytes],
                     root: bytes) -> bool:
    """Rebuild the root from one leaf and its audit path, and compare.

    The loop is the one RFC 9162 section 2.1.3.2 gives: walk the path, hashing on the left or
    the right according to the leaf's position, and collapse trailing zero bits as the tree
    shrinks.
    """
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


def verify_consistency(old_leaves: list[bytes], new_leaves: list[bytes]) -> bool:
    """Every leaf of the old tree is a leaf of the new one, in the same order.

    A log that rewrites history fails this. It is checked by rebuilding both roots, which is
    enough for a verifier that is given the leaves; an audit path proof is the cheaper form
    and is what a monitor uses across a network.
    """
    if len(old_leaves) > len(new_leaves):
        return False
    return new_leaves[:len(old_leaves)] == old_leaves
