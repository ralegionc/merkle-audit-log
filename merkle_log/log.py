"""High-level append-only audit log tying together tree, storage, and signing.

Root and proof queries run in ``O(log n)`` via :class:`CachedMerkleTree`; the
durable storage backend keeps the raw entries so the tree can be rebuilt on
startup and so a full ``O(n)`` integrity audit is always possible.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from .cached_tree import CachedMerkleTree
from .crypto import SignedTreeHead, Signer
from .hashing import hash_leaf
from .storage import Entry
from .tree import merkle_root


class AuditLog:
    """A tamper-evident, append-only log.

    Entries can only be appended, never modified or deleted through this API.
    Every append yields a new Merkle root; a signed tree head (STH) commits to
    the log's state at a point in time. Clients verify membership with inclusion
    proofs and verify append-only behaviour with consistency proofs.
    """

    def __init__(self, storage: Any, signer: Signer | None = None) -> None:
        self._storage = storage
        self._signer = signer
        self._lock = threading.Lock()
        # Incremental Merkle tree, rehydrated from durable storage on startup.
        self._tree = CachedMerkleTree()
        for leaf_hash in storage.leaf_hashes():
            self._tree.append(leaf_hash)

    # -- writes ------------------------------------------------------------- #

    def append(self, data: bytes) -> dict[str, Any]:
        leaf = hash_leaf(data)
        with self._lock:
            index = self._storage.append(data, leaf)
            self._tree.append(leaf)
            size = self._tree.size
            root = self._tree.root()
        return {"index": index, "leaf_hash": leaf, "tree_size": size, "root": root}

    # -- reads -------------------------------------------------------------- #

    def size(self) -> int:
        with self._lock:
            return self._tree.size

    def root(self) -> bytes:
        with self._lock:
            return self._tree.root()

    def signed_tree_head(self, timestamp_ms: int | None = None) -> SignedTreeHead:
        with self._lock:
            size = self._tree.size
            root = self._tree.root()
        if timestamp_ms is None:
            timestamp_ms = int(time.time() * 1000)
        signature = self._signer.sign_sth(size, root, timestamp_ms) if self._signer else b""
        return SignedTreeHead(size, root, timestamp_ms, signature)

    def inclusion_proof(self, index: int) -> dict[str, Any]:
        with self._lock:
            if not 0 <= index < self._tree.size:
                raise IndexError(index)
            return {
                "leaf_index": index,
                "tree_size": self._tree.size,
                "leaf_hash": self._tree.leaf(index),
                "proof": self._tree.inclusion_proof(index),
                "root": self._tree.root(),
            }

    def consistency_proof(self, first_size: int) -> dict[str, Any]:
        with self._lock:
            n = self._tree.size
            if not 0 <= first_size <= n:
                raise ValueError(f"first_size {first_size} out of range 0..{n}")
            return {
                "first_size": first_size,
                "second_size": n,
                "proof": self._tree.consistency_proof(first_size),
                "root": self._tree.root(),
            }

    def get_entry(self, index: int) -> Entry:
        return self._storage.get(index)

    def entries(self, start: int, end: int) -> list[Entry]:
        return self._storage.entries(start, end)

    def public_key_bytes(self) -> bytes:
        return self._signer.public_key_bytes() if self._signer else b""

    # -- self-audit --------------------------------------------------------- #

    def verify_integrity(self) -> tuple[bool, int | None]:
        """Full ``O(n)`` audit: recompute every leaf hash from stored data and
        rebuild the root independently, checking it against the live tree.

        Detects any edit to a stored entry. Returns ``(ok, first_bad_index)``.
        """
        entries = self._storage.entries(0, self._storage.size())
        recomputed: list[bytes] = []
        for e in entries:
            if hash_leaf(e.data) != e.leaf_hash:
                return False, e.index
            recomputed.append(e.leaf_hash)
        # Independent root recomputation (pure implementation) vs the live tree.
        if merkle_root(recomputed) != self.root():
            return False, len(recomputed)
        return True, None
