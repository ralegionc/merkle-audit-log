"""Incremental Merkle tree with a persistent node cache (Trillian-style).

The pure functions in :mod:`merkle_log.tree` are correct and RFC-anchored, but
they recompute the whole tree from the leaf list on every call -- ``O(n)`` per
root or proof. This module keeps the same RFC 6962 tree shape while caching the
hash of every *complete* (fully populated, perfect) subtree.

Key insight: a complete subtree's hash never changes once its last leaf is
added, so it is cached permanently. Only the ``O(log n)`` "ephemeral" nodes
along the tree's right edge are recomputed on demand. That makes append, root,
inclusion proofs and consistency proofs all ``O(log n)``.

A node ``(level, index)`` covers leaves ``[index * 2^level, (index+1) * 2^level)``.
"""

from __future__ import annotations

from .hashing import empty_root, hash_children


class CachedMerkleTree:
    def __init__(self) -> None:
        self._size = 0
        # Cache of node hashes. Complete-subtree nodes are inserted on append and
        # never mutate; leaves live at level 0. Ephemeral nodes are NOT cached.
        self._cache: dict[tuple[int, int], bytes] = {}

    @property
    def size(self) -> int:
        return self._size

    def leaf(self, index: int) -> bytes:
        return self._cache[(0, index)]

    # -- mutation ----------------------------------------------------------- #

    def append(self, leaf_hash: bytes) -> int:
        index = self._size
        self._cache[(0, index)] = leaf_hash
        self._size += 1
        # Walk up while this node is a right child: its parent subtree just became
        # complete, so compute and cache it. Amortized O(1), worst case O(log n).
        level, node = 0, index
        while node % 2 == 1:
            parent = (level + 1, node // 2)
            self._cache[parent] = hash_children(
                self._cache[(level, node - 1)], self._cache[(level, node)]
            )
            level, node = parent

        return index

    # -- node hashing ------------------------------------------------------- #

    def _node(self, level: int, index: int) -> bytes:
        """Hash of node ``(level, index)``; cached if complete, else ephemeral."""
        cached = self._cache.get((level, index))
        if cached is not None:
            return cached
        # Only reachable for ephemeral (partially populated) internal nodes.
        left = self._node(level - 1, 2 * index)
        right_start = (2 * index + 1) * (1 << (level - 1))
        if right_start >= self._size:
            return left  # right half empty: ephemeral node passes the left child up
        return hash_children(left, self._node(level - 1, 2 * index + 1))

    def _range_root(self, offset: int, length: int) -> bytes:
        """Merkle Tree Hash of leaves ``[offset, offset+length)`` (RFC recursion)."""
        if length == 1:
            return self._node(0, offset)
        if (length & (length - 1)) == 0 and offset % length == 0:
            # Aligned perfect subtree -> a single (cached) node.
            return self._node(length.bit_length() - 1, offset // length)
        k = 1
        while (k << 1) < length:
            k <<= 1
        return hash_children(
            self._range_root(offset, k), self._range_root(offset + k, length - k)
        )

    # -- queries ------------------------------------------------------------ #

    def root(self) -> bytes:
        if self._size == 0:
            return empty_root()
        level = 0
        while (1 << level) < self._size:
            level += 1
        return self._node(level, 0)

    def inclusion_proof(self, m: int) -> list[bytes]:
        if not 0 <= m < self._size:
            raise IndexError(m)
        proof: list[bytes] = []
        node, last, level = m, self._size - 1, 0
        while last > 0:
            if node % 2 == 1:  # right child -> sibling on the left
                proof.append(self._node(level, node - 1))
            elif node < last:  # left child that has a right sibling
                proof.append(self._node(level, node + 1))
            # node == last and even: lone rightmost node, carried up (no sibling)
            node //= 2
            last //= 2
            level += 1
        return proof

    def consistency_proof(self, first: int) -> list[bytes]:
        n = self._size
        if not 0 <= first <= n:
            raise ValueError(f"first size {first} out of range 0..{n}")
        if first == 0 or first == n:
            return []
        return self._subproof(first, 0, n, True)

    def _subproof(self, m: int, offset: int, length: int, b: bool) -> list[bytes]:
        if m == length:
            return [] if b else [self._range_root(offset, length)]
        k = 1
        while (k << 1) < length:
            k <<= 1
        if m <= k:
            return self._subproof(m, offset, k, b) + [self._range_root(offset + k, length - k)]
        return self._subproof(m - k, offset + k, length - k, False) + [self._range_root(offset, k)]

    # -- test-only helpers -------------------------------------------------- #

    def _rebuild(self) -> None:
        leaves = [self._cache[(0, i)] for i in range(self._size)]
        self._cache = {}
        self._size = 0
        for lh in leaves:
            self.append(lh)

    def _tamper_leaf(self, index: int, new_leaf_hash: bytes) -> None:
        """Simulate an attacker rewriting a leaf and re-deriving the tree."""
        self._cache[(0, index)] = new_leaf_hash
        self._rebuild()
