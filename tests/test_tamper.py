"""Adversarial tests: prove the system *detects* tampering, not just that it
works on the happy path. Catching attacks is the entire value proposition.
"""

from merkle_log import (
    AuditLog,
    Signer,
    SqliteStorage,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from merkle_log.hashing import hash_leaf


def build(n=8):
    log = AuditLog(SqliteStorage(":memory:"), signer=Signer.generate())
    for i in range(n):
        log.append(f"event-{i}".encode())
    return log


def test_integrity_holds_before_any_tampering():
    ok, bad = build().verify_integrity()
    assert ok and bad is None


def test_direct_database_edit_is_detected():
    log = build()
    log._storage.raw_tamper_set_data(3, b"forged payload")
    ok, bad = log.verify_integrity()
    assert not ok and bad == 3


def test_even_a_consistent_rewrite_changes_the_root():
    # Attacker who also fixes the leaf hash defeats the naive integrity check,
    # but cannot preserve the Merkle root -- so any signed STH still exposes it.
    honest = [hash_leaf(f"event-{i}".encode()) for i in range(6)]
    forged = list(honest)
    forged[2] = hash_leaf(b"forged")
    assert merkle_root(honest) != merkle_root(forged)


def test_flipped_bit_in_consistency_proof_is_rejected():
    log = build(6)
    old_root, old_size = log.root(), log.size()
    log.append(b"legit-6")
    log.append(b"legit-7")
    cp = log.consistency_proof(old_size)
    assert verify_consistency(old_size, cp["second_size"], old_root, cp["root"], cp["proof"])
    forged_root = bytearray(cp["root"])
    forged_root[0] ^= 0xFF
    assert not verify_consistency(
        old_size, cp["second_size"], old_root, bytes(forged_root), cp["proof"]
    )


def test_inclusion_proof_rejects_forged_leaf():
    log = build(8)
    ip = log.inclusion_proof(4)
    assert not verify_inclusion(
        ip["leaf_index"], ip["tree_size"], hash_leaf(b"forged"), ip["proof"], ip["root"]
    )
