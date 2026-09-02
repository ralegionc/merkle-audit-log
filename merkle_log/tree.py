"""RFC 6962 Merkle history tree: roots, inclusion proofs, consistency proofs.

All functions here are pure and operate on in-memory lists of *leaf hashes*
(each a 32-byte SHA-256 digest from :func:`merkle_log.hashing.hash_leaf`).
Keeping the math side-effect free makes it trivial to property-test.

Proof *generation* follows the recursive definitions in RFC 6962 Section 2.1.
Proof *verification* uses the iterative algorithms from RFC 6962-bis
Sections 2.1.3.2 (inclusion) and 2.1.4.2 (consistency) -- the algorithms real
clients run. Generating one way and verifying another is deliberate: the two
independent implementations cross-check each other under property testing.
"""

from __future__ import annotations

from .hashing import empty_root, hash_children


def _largest_power_of_two_below(n: int) -> int:
    """Largest power of two strictly less than ``n`` (requires n > 1)."""
    if n <= 1:
        raise ValueError("n must be > 1")
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _is_power_of_two(x: int) -> bool:
    return x > 0 and (x & (x - 1)) == 0


# --------------------------------------------------------------------------- #
# Proof generation (recursive RFC 6962 definitions)
# --------------------------------------------------------------------------- #

def merkle_root(leaves: list[bytes]) -> bytes:
    """Merkle Tree Hash (MTH) of a list of leaf hashes."""
    n = len(leaves)
    if n == 0:
        return empty_root()
    if n == 1:
        return leaves[0]
    k = _largest_power_of_two_below(n)
    return hash_children(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], m: int) -> list[bytes]:
    """Audit path proving ``leaves[m]`` is a member of the tree (RFC PATH)."""
    n = len(leaves)
    if not 0 <= m < n:
        raise IndexError("leaf index out of range")
    return _inclusion_proof(leaves, m)


def _inclusion_proof(leaves: list[bytes], m: int) -> list[bytes]:
    n = len(leaves)
    if n == 1:
        return []
    k = _largest_power_of_two_below(n)
    if m < k:
        return _inclusion_proof(leaves[:k], m) + [merkle_root(leaves[k:])]
    return _inclusion_proof(leaves[k:], m - k) + [merkle_root(leaves[:k])]


def consistency_proof(leaves: list[bytes], m: int) -> list[bytes]:
    """Prove the size-``m`` prefix tree is a subset of the current tree (RFC PROOF)."""
    n = len(leaves)
    if not 0 <= m <= n:
        raise ValueError("first size out of range")
    if m == 0 or m == n:
        return []
    return _subproof(m, leaves, True)


def _subproof(m: int, leaves: list[bytes], b: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if b else [merkle_root(leaves)]
    k = _largest_power_of_two_below(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [merkle_root(leaves[:k])]


# --------------------------------------------------------------------------- #
# Proof verification (iterative RFC 6962-bis algorithms)
# --------------------------------------------------------------------------- #

def verify_inclusion(
    m: int, n: int, leaf_hash: bytes, proof: list[bytes], root: bytes
) -> bool:
    """Verify an inclusion proof for leaf index ``m`` in a tree of size ``n``.

    Recomputes the root from ``leaf_hash`` and the audit path and compares it
    to the expected ``root``. Returns ``False`` on any mismatch.
    """
    if m >= n or m < 0:
        return False
    fn, sn = m, n - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            r = hash_children(p, r)
            if not (fn & 1):
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(
    first: int,
    second: int,
    first_hash: bytes,
    second_hash: bytes,
    proof: list[bytes],
) -> bool:
    """Verify that a size-``first`` tree is a prefix of a size-``second`` tree.

    This is the tamper-evidence guarantee: a client who trusted ``first_hash``
    at size ``first`` can confirm the log only *appended* to reach
    ``second_hash`` at size ``second`` -- nothing earlier was altered.
    """
    if first > second or first < 0:
        return False
    if first == second:
        return len(proof) == 0 and first_hash == second_hash
    if first == 0:
        # The empty tree is a prefix of every tree; RFC emits an empty proof.
        return len(proof) == 0

    path = list(proof)
    if _is_power_of_two(first):
        # The first node (== first_hash) is omitted by the prover; restore it.
        path = [first_hash] + path
    if not path:
        return False

    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = hash_children(c, fr)
            sr = hash_children(c, sr)
            if not (fn & 1):
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = hash_children(sr, c)
        fn >>= 1
        sn >>= 1

    return fr == first_hash and sr == second_hash and sn == 0
