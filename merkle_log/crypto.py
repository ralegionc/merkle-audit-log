"""Ed25519 signing of Signed Tree Heads (STHs).

A Signed Tree Head is the log's public commitment: "at time T, I had exactly
``size`` entries and their Merkle root was ``root_hash``". Because it is signed,
nobody can forge or backdate a commitment. Given two STHs a monitor can request
a consistency proof and confirm the log only ever appended.

The signed payload is a fixed, canonical byte serialization so signing and
verification never disagree about framing.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

STH_MAGIC = b"STH1"


def serialize_sth(size: int, root_hash: bytes, timestamp_ms: int) -> bytes:
    """Canonical serialization signed by the log (magic || size || ts || root)."""
    return STH_MAGIC + struct.pack(">QQ", size, timestamp_ms) + root_hash


@dataclass(frozen=True)
class SignedTreeHead:
    tree_size: int
    root_hash: bytes
    timestamp_ms: int
    signature: bytes


class Signer:
    """Holds an Ed25519 private key and signs tree heads."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._key = private_key

    @classmethod
    def generate(cls) -> Signer:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> Signer:
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    def private_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def public_key_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign_sth(self, size: int, root_hash: bytes, timestamp_ms: int) -> bytes:
        return self._key.sign(serialize_sth(size, root_hash, timestamp_ms))


def verify_sth_signature(
    public_key_bytes: bytes,
    size: int,
    root_hash: bytes,
    timestamp_ms: int,
    signature: bytes,
) -> bool:
    """Verify an STH signature against a raw Ed25519 public key."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        pub.verify(signature, serialize_sth(size, root_hash, timestamp_ms))
        return True
    except (InvalidSignature, ValueError):
        return False


def sth_to_dict(sth: SignedTreeHead) -> dict:
    """Portable JSON-friendly form of an STH (hashes/signature as hex)."""
    return {
        "tree_size": sth.tree_size,
        "root": sth.root_hash.hex(),
        "timestamp_ms": sth.timestamp_ms,
        "signature": sth.signature.hex(),
    }


def sth_from_dict(d: dict) -> SignedTreeHead:
    """Inverse of :func:`sth_to_dict`."""
    return SignedTreeHead(
        int(d["tree_size"]),
        bytes.fromhex(d["root"]),
        int(d["timestamp_ms"]),
        bytes.fromhex(d["signature"]),
    )
