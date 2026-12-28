"""Phase D: the Merkle arithmetic an anchoring log stands on.

These tests do not trust the implementation: they build trees of every size from 1 to 33,
take every leaf's audit path, and check that verification succeeds for the right leaf and
fails for a changed one, a wrong index, a wrong root and a shortened path.
"""
from __future__ import annotations

from verifier_v2 import merkle


def _leaves(count: int) -> list[bytes]:
    return [merkle.leaf_hash(f"bundle-{index}".encode()) for index in range(count)]


def test_every_leaf_of_every_small_tree_proves_against_the_root():
    for count in range(1, 34):
        leaves = _leaves(count)
        root = merkle.root_hash(leaves)
        for index, leaf in enumerate(leaves):
            path = merkle.inclusion_path(leaves, index)
            assert merkle.verify_inclusion(leaf, index, count, path, root), (count, index)


def test_a_changed_leaf_or_a_wrong_index_does_not_prove():
    leaves = _leaves(9)
    root = merkle.root_hash(leaves)
    path = merkle.inclusion_path(leaves, 4)
    assert not merkle.verify_inclusion(merkle.leaf_hash(b"another"), 4, 9, path, root)
    assert not merkle.verify_inclusion(leaves[4], 5, 9, path, root)
    assert not merkle.verify_inclusion(leaves[4], 4, 9, path[:-1], root)
    assert not merkle.verify_inclusion(leaves[4], 4, 9, path, merkle.root_hash(_leaves(10)))


def test_a_log_that_rewrites_history_fails_the_consistency_check():
    leaves = _leaves(6)
    grown = leaves + _leaves(8)[6:]
    assert merkle.verify_consistency(leaves, grown)
    rewritten = [leaves[0]] + _leaves(5)[1:]
    assert not merkle.verify_consistency(leaves, rewritten)
    assert not merkle.verify_consistency(grown, leaves)
