"""Gossip core: STH stores, split-view detection, and the hub's guarantees."""

import pytest

from auditor.gossip import GossipHub, detect_split_view
from merkle_log import (
    AuditLog,
    InMemorySthStore,
    InMemoryStorage,
    Signer,
    SqliteSthStore,
    tree,
)
from merkle_log.crypto import sth_from_dict, sth_to_dict


def forked(signer, n=5):
    a = AuditLog(InMemoryStorage(), signer=signer)
    b = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(n):
        a.append(f"A{i}".encode())
        b.append(f"B{i}".encode())
    return a, b


def test_sth_serialization_roundtrip():
    log = AuditLog(InMemoryStorage(), signer=Signer.generate())
    log.append(b"x")
    sth = log.signed_tree_head()
    assert sth_from_dict(sth_to_dict(sth)) == sth


@pytest.mark.parametrize("store_cls", [InMemorySthStore, SqliteSthStore])
def test_store_dedup_and_keeps_divergent_root(store_cls):
    log = AuditLog(InMemoryStorage(), signer=Signer.generate())
    log.append(b"x")
    sth = log.signed_tree_head()
    store = store_cls()
    assert store.add(sth) is True
    assert store.add(sth) is False  # idempotent
    forged = sth_from_dict({**sth_to_dict(sth), "root": "bb" * 32})
    assert store.add(forged) is True  # second root at same size is evidence, kept
    assert len(store.get_by_size(sth.tree_size)) == 2


def test_detects_same_size_divergence():
    signer = Signer.generate()
    a, b = forked(signer, 5)
    ev = detect_split_view(
        [a.signed_tree_head(), b.signed_tree_head()], signer.public_key_bytes()
    )
    assert ev is not None and ev.reason == "same size, different root"


def test_no_false_positive_for_honest_growth():
    signer = Signer.generate()
    log = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        log.append(f"e{i}".encode())
    s5 = log.signed_tree_head()
    log.append(b"e5")
    log.append(b"e6")
    s7 = log.signed_tree_head()

    def fetch_cons(first, second):
        leaves = [log._tree.leaf(i) for i in range(second)]
        return tree.consistency_proof(leaves, first)

    assert detect_split_view([s5, s7], signer.public_key_bytes(), fetch_cons) is None


def test_ignores_sths_from_a_different_key():
    signer = Signer.generate()
    ours = AuditLog(InMemoryStorage(), signer=signer)
    ours.append(b"a")
    foreign = AuditLog(InMemoryStorage(), signer=Signer.generate())
    foreign.append(b"x")
    # A head signed by another key is not evidence against our log.
    ev = detect_split_view(
        [ours.signed_tree_head(), foreign.signed_tree_head()], signer.public_key_bytes()
    )
    assert ev is None


def test_hub_flags_conflict_and_rejects_foreign():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    a, b = forked(signer, 4)
    hub = GossipHub(pk)
    assert hub.submit(a.signed_tree_head()) is None
    conflict = hub.submit(b.signed_tree_head())
    assert conflict is not None and conflict.reason == "same size, different root"
    assert len(hub.conflicts()) == 1
    foreign = AuditLog(InMemoryStorage(), signer=Signer.generate())
    foreign.append(b"x")
    with pytest.raises(ValueError):
        hub.submit(foreign.signed_tree_head())
