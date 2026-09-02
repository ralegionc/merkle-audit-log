"""RFC 6962 hashing primitives.

The Merkle tree uses domain separation between leaf and internal nodes to
defend against second-preimage attacks: leaves are hashed with a 0x00 prefix
and internal nodes with a 0x01 prefix. An attacker therefore cannot pass off
an internal node as a leaf (or vice versa) to forge a proof.

See RFC 6962, Section 2.1.
"""

from __future__ import annotations

import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

# Length of a SHA-256 digest in bytes.
HASH_SIZE = 32


def sha256(data: bytes) -> bytes:
    """Return the raw SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def hash_leaf(data: bytes) -> bytes:
    """Hash a leaf entry: ``leaf_hash = SHA-256(0x00 || data)``."""
    return sha256(LEAF_PREFIX + data)


def hash_children(left: bytes, right: bytes) -> bytes:
    """Hash two child hashes into a parent: ``SHA-256(0x01 || left || right)``."""
    return sha256(NODE_PREFIX + left + right)


def empty_root() -> bytes:
    """Merkle Tree Hash of an empty list: ``SHA-256("")`` per RFC 6962."""
    return sha256(b"")
