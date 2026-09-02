"""Property-based tests (Hypothesis).

The point of the whole system is: *for any* sequence of appends and *any*
index, proofs must verify -- and any corruption must be caught. Property tests
express exactly that universal quantifier, exploring inputs example tests miss.
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from merkle_log import (
    consistency_proof,
    inclusion_proof,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from merkle_log.hashing import hash_leaf

entry_lists = st.lists(st.binary(min_size=0, max_size=16), min_size=1, max_size=80)


@settings(max_examples=300)
@given(entry_lists, st.data())
def test_inclusion_proof_always_verifies(items, data):
    lv = [hash_leaf(x) for x in items]
    n, root = len(lv), merkle_root([hash_leaf(x) for x in items])
    m = data.draw(st.integers(min_value=0, max_value=n - 1))
    assert verify_inclusion(m, n, lv[m], inclusion_proof(lv, m), root)


@settings(max_examples=300)
@given(entry_lists, st.data())
def test_consistency_proof_always_verifies(items, data):
    lv = [hash_leaf(x) for x in items]
    n = len(lv)
    first = data.draw(st.integers(min_value=0, max_value=n))
    lo, hi = merkle_root(lv[:first]), merkle_root(lv)
    assert verify_consistency(first, n, lo, hi, consistency_proof(lv, first))


@given(entry_lists)
def test_root_is_deterministic(items):
    lv = [hash_leaf(x) for x in items]
    assert merkle_root(lv) == merkle_root(list(lv))


@given(entry_lists, st.data())
def test_wrong_leaf_is_rejected(items, data):
    lv = [hash_leaf(x) for x in items]
    n, root = len(lv), merkle_root(lv)
    m = data.draw(st.integers(min_value=0, max_value=n - 1))
    forged = hash_leaf(b"__definitely_not_in_the_tree__")
    if forged != lv[m]:
        assert not verify_inclusion(m, n, forged, inclusion_proof(lv, m), root)


@given(entry_lists, st.data())
def test_corrupted_audit_path_is_rejected(items, data):
    lv = [hash_leaf(x) for x in items]
    n, root = len(lv), merkle_root(lv)
    m = data.draw(st.integers(min_value=0, max_value=n - 1))
    proof = inclusion_proof(lv, m)
    if proof:
        i = data.draw(st.integers(min_value=0, max_value=len(proof) - 1))
        corrupted = bytearray(proof[i])
        corrupted[0] ^= 0xFF
        proof2 = list(proof)
        proof2[i] = bytes(corrupted)
        assert not verify_inclusion(m, n, lv[m], proof2, root)


@given(entry_lists, st.data())
def test_consistency_rejects_forked_second_root(items, data):
    lv = [hash_leaf(x) for x in items]
    n = len(lv)
    first = data.draw(st.integers(min_value=1, max_value=n))
    lo, hi = merkle_root(lv[:first]), merkle_root(lv)
    proof = consistency_proof(lv, first)
    forked = bytearray(hi)
    forked[0] ^= 0xFF
    assert not verify_consistency(first, n, lo, bytes(forked), proof)
