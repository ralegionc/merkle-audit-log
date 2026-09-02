"""End-to-end narrated demo of the Merkle audit log.

Run: ``python demo.py``

Walks through the whole guarantee: append events, sign a tree head, prove an
entry is included, prove the log only grew -- then tamper with history and watch
every safeguard fire.
"""

from __future__ import annotations

from merkle_log import (
    AuditLog,
    Signer,
    SqliteStorage,
    hash_leaf,
    verify_consistency,
    verify_inclusion,
    verify_sth_signature,
)


def rule(title: str) -> None:
    print("\n" + "=" * 68 + f"\n{title}\n" + "=" * 68)


def main() -> None:
    log = AuditLog(SqliteStorage(":memory:"), signer=Signer.generate())

    rule("1. Append audit events")
    events = [
        b'{"actor":"alice","action":"role.grant","target":"billing-admin"}',
        b'{"actor":"bob","action":"config.update","key":"max_seats"}',
        b'{"actor":"alice","action":"secret.rotate","target":"stripe"}',
        b'{"actor":"carol","action":"user.delete","target":"dan"}',
        b'{"actor":"bob","action":"login","ip":"10.0.0.9"}',
    ]
    for e in events:
        r = log.append(e)
        print(f"  #{r['index']}  root={r['root'].hex()[:16]}...  {e.decode()[:48]}")

    rule("2. Signed Tree Head (the log's public commitment)")
    sth = log.signed_tree_head()
    print(f"  tree_size = {sth.tree_size}")
    print(f"  root      = {sth.root_hash.hex()}")
    print(f"  signature = {sth.signature.hex()[:32]}...")
    ok = verify_sth_signature(
        log.public_key_bytes(), sth.tree_size, sth.root_hash, sth.timestamp_ms, sth.signature
    )
    print(f"  signature verifies against public key? {ok}")

    rule("3. Prove entry #2 is in the log (inclusion proof)")
    ip = log.inclusion_proof(2)
    print(f"  audit path is {len(ip['proof'])} hashes (log2 of tree size)")
    ok = verify_inclusion(ip["leaf_index"], ip["tree_size"], ip["leaf_hash"], ip["proof"], ip["root"])
    print(f"  proof verifies? {ok}")

    rule("4. Prove the log only appended (consistency proof)")
    old_root, old_size = log.root(), log.size()
    log.append(b'{"actor":"alice","action":"login","ip":"10.0.0.4"}')
    log.append(b'{"actor":"carol","action":"export","target":"audit.csv"}')
    cp = log.consistency_proof(old_size)
    ok = verify_consistency(old_size, cp["second_size"], old_root, cp["root"], cp["proof"])
    print(f"  grew from size {old_size} -> {cp['second_size']}")
    print(f"  consistency proof verifies old root is a prefix of new root? {ok}")

    rule("5. Tamper attempt A -- edit a stored entry in the database")
    log._storage.raw_tamper_set_data(1, b'{"actor":"bob","action":"config.update","key":"HACKED"}')
    integrity_ok, bad = log.verify_integrity()
    print(f"  integrity check passed? {integrity_ok}  (first bad index: {bad})")
    print("  --> the recomputed leaf hash no longer matches the stored hash.")

    rule("6. Tamper attempt B -- rewrite history and re-hash to hide it")
    honest = [hash_leaf(e) for e in events]
    forged = list(honest)
    forged[1] = hash_leaf(b'{"actor":"bob","action":"config.update","key":"HACKED"}')
    from merkle_log import merkle_root

    print(f"  honest size-5 root = {merkle_root(honest).hex()[:24]}...")
    print(f"  forged size-5 root = {merkle_root(forged).hex()[:24]}...")
    print("  --> even a fully re-hashed rewrite cannot reproduce the SIGNED root,")
    print("      so any auditor holding the old STH detects the divergence.")

    print("\nDone. The log is append-only and tamper-evident end to end.\n")


if __name__ == "__main__":
    main()
