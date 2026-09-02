"""Known-answer tests anchored to RFC 6962 published values.

These pin the implementation to the standard. The size-8 root in particular is
an *external* anchor: if our hashing or tree shape drifts from RFC 6962, this
value stops matching. Everything else in the suite builds on that trust.
"""

import hashlib

from merkle_log import (
    consistency_proof,
    inclusion_proof,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from merkle_log.hashing import hash_leaf

# The eight leaf inputs used by RFC 6962's reference test vectors.
RFC_INPUTS = [
    bytes.fromhex(h)
    for h in [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ]
]


def leaves(n):
    return [hash_leaf(x) for x in RFC_INPUTS[:n]]


def test_empty_tree_is_sha256_of_empty_string():
    assert merkle_root([]) == hashlib.sha256(b"").digest()
    assert (
        merkle_root([]).hex()
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_single_leaf_matches_rfc_value():
    assert (
        hash_leaf(b"").hex()
        == "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    )


def test_rfc6962_size8_root_matches_standard():
    assert (
        merkle_root(leaves(8)).hex()
        == "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"
    )


def test_inclusion_proof_length_is_logarithmic():
    assert len(inclusion_proof(leaves(8), 0)) == 3
    assert len(inclusion_proof(leaves(8), 7)) == 3


def test_all_inclusion_proofs_verify_for_rfc_inputs():
    lv = leaves(8)
    root = merkle_root(lv)
    for m in range(8):
        assert verify_inclusion(m, 8, lv[m], inclusion_proof(lv, m), root)


def test_all_consistency_proofs_verify_for_rfc_inputs():
    for second in range(1, 9):
        hi = leaves(second)
        rhi = merkle_root(hi)
        for first in range(second + 1):
            lo = merkle_root(leaves(first))
            assert verify_consistency(first, second, lo, rhi, consistency_proof(hi, first))
