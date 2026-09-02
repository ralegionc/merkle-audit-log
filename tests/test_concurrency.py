"""Concurrency tests: parallel appends must yield a gap-free, verifiable log."""

import threading

from merkle_log import AuditLog, Signer, SqliteStorage, merkle_root, verify_inclusion
from merkle_log.hashing import hash_leaf


def test_concurrent_appends_are_contiguous_and_verifiable():
    log = AuditLog(SqliteStorage(":memory:"), signer=Signer.generate())
    total, workers = 200, 8
    per = total // workers
    barrier = threading.Barrier(workers)

    def worker(w):
        barrier.wait()  # maximize contention
        for i in range(per):
            log.append(f"w{w}-i{i}".encode())

    threads = [threading.Thread(target=worker, args=(w,)) for w in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert log.size() == total
    entries = log.entries(0, total)
    # indices are exactly 0..total-1 with no gaps or duplicates
    assert [e.index for e in entries] == list(range(total))
    # cached root equals a root recomputed from storage
    leaves = [e.leaf_hash for e in entries]
    assert merkle_root(leaves) == log.root()
    # every stored leaf hash matches its data
    for e in entries:
        assert hash_leaf(e.data) == e.leaf_hash
    # spot-check inclusion proofs at the edges and middle
    for m in (0, 1, total // 2, total - 1):
        p = log.inclusion_proof(m)
        assert verify_inclusion(m, total, leaves[m], p["proof"], p["root"])
