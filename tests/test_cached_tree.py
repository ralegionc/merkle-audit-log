"""The cached O(log n) tree must be byte-for-byte identical to the pure,
RFC-anchored implementation -- for every size, index, and consistency split.
This equivalence is what lets us trust the fast path.
"""

import pytest

from merkle_log import consistency_proof, inclusion_proof, merkle_root
from merkle_log.cached_tree import CachedMerkleTree
from merkle_log.hashing import hash_leaf

MAX = 130
LEAVES = [hash_leaf(bytes([i & 0xFF, (i >> 8) & 0xFF, 0x5A])) for i in range(MAX)]


def test_cached_matches_pure_for_all_sizes_and_proofs():
    ct = CachedMerkleTree()
    for n in range(MAX + 1):
        sub = LEAVES[:n]
        assert ct.root() == merkle_root(sub), f"root mismatch at n={n}"
        for m in range(n):
            assert ct.inclusion_proof(m) == inclusion_proof(sub, m), f"incl n={n} m={m}"
        for first in range(n + 1):
            assert ct.consistency_proof(first) == consistency_proof(sub, first), (
                f"cons n={n} first={first}"
            )
        if n < MAX:
            ct.append(LEAVES[n])


def test_cached_inclusion_proof_out_of_range():
    ct = CachedMerkleTree()
    for i in range(4):
        ct.append(LEAVES[i])
    with pytest.raises(IndexError):
        ct.inclusion_proof(4)


def test_tamper_leaf_changes_root_to_match_rewritten_tree():
    ct = CachedMerkleTree()
    for i in range(10):
        ct.append(LEAVES[i])
    before = ct.root()
    ct._tamper_leaf(4, hash_leaf(b"forged"))
    assert ct.root() != before
    rewritten = LEAVES[:10].copy()
    rewritten[4] = hash_leaf(b"forged")
    assert ct.root() == merkle_root(rewritten)
