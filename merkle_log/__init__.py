"""Tamper-evident, append-only Merkle audit log (RFC 6962 style)."""

from .cached_tree import CachedMerkleTree
from .crypto import SignedTreeHead, Signer, serialize_sth, verify_sth_signature
from .hashing import empty_root, hash_children, hash_leaf, sha256
from .log import AuditLog
from .publisher import Publisher
from .sth_store import InMemorySthStore, SqliteSthStore
from .storage import Entry, InMemoryStorage, SqliteStorage
from .tree import (
    consistency_proof,
    inclusion_proof,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)

__all__ = [
    "sha256",
    "hash_leaf",
    "hash_children",
    "empty_root",
    "merkle_root",
    "inclusion_proof",
    "consistency_proof",
    "verify_inclusion",
    "verify_consistency",
    "AuditLog",
    "Publisher",
    "CachedMerkleTree",
    "Entry",
    "InMemoryStorage",
    "SqliteStorage",
    "Signer",
    "SignedTreeHead",
    "serialize_sth",
    "verify_sth_signature",
    "sth_to_dict",
    "sth_from_dict",
    "InMemorySthStore",
    "SqliteSthStore",
]
