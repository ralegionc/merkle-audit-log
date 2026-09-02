"""Gossip and split-view (equivocation) detection.

A single auditor cannot detect a *split view*: a malicious log can show two
different but internally-consistent, validly-signed histories to two audiences.
Each victim sees a perfectly valid append-only log. The only defense is gossip:
auditors pool the signed tree heads (STHs) they have seen, and cross-check them.

Two signals prove equivocation:

  * **Same size, different root** -- two authentic STHs at the same ``tree_size``
    with different roots. Undeniable, and needs no interaction with the log.
  * **Broken consistency** -- for two heads at different sizes, the log cannot
    produce a consistency proof bridging them (they belong to different forks).

Both are non-repudiable because the STHs are signed by the log's own key.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from merkle_log.crypto import SignedTreeHead, verify_sth_signature
from merkle_log.sth_store import InMemorySthStore
from merkle_log.tree import verify_consistency

FetchConsistency = Callable[[int, int], list[bytes]]


@dataclass(frozen=True)
class Equivocation:
    """Evidence that a log signed two contradictory tree heads."""

    a: SignedTreeHead
    b: SignedTreeHead
    reason: str


class SplitViewAlert(Exception):
    def __init__(self, evidence: Equivocation) -> None:
        super().__init__(
            f"split-view detected ({evidence.reason}) at sizes "
            f"{evidence.a.tree_size}/{evidence.b.tree_size}"
        )
        self.evidence = evidence


def detect_split_view(
    sths: list[SignedTreeHead],
    public_key: bytes,
    fetch_consistency: FetchConsistency | None = None,
) -> Equivocation | None:
    """Return evidence of equivocation among ``sths``, or ``None`` if consistent.

    Only STHs whose signature verifies under ``public_key`` are considered --
    an attacker cannot frame an honest log with unsigned garbage. If
    ``fetch_consistency`` is given, heads at different sizes are also checked.
    """
    authentic = [
        s
        for s in sths
        if verify_sth_signature(public_key, s.tree_size, s.root_hash, s.timestamp_ms, s.signature)
    ]

    by_size: dict[int, SignedTreeHead] = {}
    for s in authentic:
        prev = by_size.get(s.tree_size)
        if prev is not None and prev.root_hash != s.root_hash:
            return Equivocation(prev, s, "same size, different root")
        if prev is None:
            by_size[s.tree_size] = s

    if fetch_consistency is not None:
        uniq = sorted(by_size.values(), key=lambda s: s.tree_size)
        for i in range(len(uniq)):
            for j in range(i + 1, len(uniq)):
                a, b = uniq[i], uniq[j]  # a.tree_size < b.tree_size
                proof = fetch_consistency(a.tree_size, b.tree_size)
                if not verify_consistency(
                    a.tree_size, b.tree_size, a.root_hash, b.root_hash, proof
                ):
                    return Equivocation(a, b, "consistency proof failed between observed heads")

    return None


class GossipHub:
    """Server-side pool of STHs submitted by many auditors.

    Knows one log's public key and stores only authentic STHs, so any same-size
    root divergence it holds is undeniable proof of equivocation.
    """

    def __init__(self, public_key: bytes, store: InMemorySthStore | None = None) -> None:
        self.public_key = public_key
        self.store = store if store is not None else InMemorySthStore()

    def submit(self, sth: SignedTreeHead) -> Equivocation | None:
        if not verify_sth_signature(
            self.public_key, sth.tree_size, sth.root_hash, sth.timestamp_ms, sth.signature
        ):
            raise ValueError("STH signature does not verify for this log")
        conflict: Equivocation | None = None
        for existing in self.store.get_by_size(sth.tree_size):
            if existing.root_hash != sth.root_hash:
                conflict = Equivocation(existing, sth, "same size, different root")
                break
        self.store.add(sth)
        return conflict

    def known(self) -> list[SignedTreeHead]:
        return self.store.all()

    def conflicts(self) -> list[Equivocation]:
        found: list[Equivocation] = []
        by_size: dict[int, SignedTreeHead] = {}
        for s in self.store.all():
            prev = by_size.get(s.tree_size)
            if prev is not None and prev.root_hash != s.root_hash:
                found.append(Equivocation(prev, s, "same size, different root"))
            elif prev is None:
                by_size[s.tree_size] = s
        return found


class HttpGossipClient:
    """Client-side view of a remote hub over HTTP.

    Works against a single-log :class:`GossipHub` (``log_id=None``) or a
    :class:`MultiLogHub`, in which case it routes to ``/logs/{log_id}/sths`` and
    can self-register the log with its public key.
    """

    def __init__(self, client, log_id: str | None = None, public_key: bytes | None = None) -> None:
        self._c = client
        self.log_id = log_id
        self._public_key = public_key

    def _sths_path(self) -> str:
        return f"/logs/{self.log_id}/sths" if self.log_id else "/sths"

    def register(self) -> None:
        """Register this log with a multi-log hub (no-op for single-log hubs)."""
        if self.log_id and self._public_key is not None:
            self._c.post("/logs", json={"public_key": self._public_key.hex()})

    def submit(self, sth: SignedTreeHead) -> Equivocation | None:
        from merkle_log.crypto import sth_from_dict, sth_to_dict

        r = self._c.post(self._sths_path(), json=sth_to_dict(sth)).json()
        c = r.get("conflict")
        if c:
            return Equivocation(sth_from_dict(c["a"]), sth_from_dict(c["b"]), c["reason"])
        return None

    def known(self) -> list[SignedTreeHead]:
        from merkle_log.crypto import sth_from_dict

        r = self._c.get(self._sths_path()).json()
        return [sth_from_dict(d) for d in r["sths"]]


class MeshGossip:
    """Peer-to-peer gossip -- no central hub required.

    Each auditor keeps a local STH store and shares heads directly with peers.
    A "peer" is anything exposing ``submit(sth)`` and ``known()`` -- typically an
    :class:`HttpGossipClient` pointing at another auditor's peer server (which is
    just a :class:`GossipHub` over that auditor's own store). Because every node
    both stores and forwards, a split view is caught even if the two victims
    never talk to the same central party.
    """

    def __init__(
        self,
        public_key: bytes,
        local_store: InMemorySthStore | None = None,
        peers: list | None = None,
    ) -> None:
        self.public_key = public_key
        self.local = local_store if local_store is not None else InMemorySthStore()
        self.peers = list(peers or [])

    def _local_conflict(self, sth: SignedTreeHead) -> Equivocation | None:
        for existing in self.local.get_by_size(sth.tree_size):
            if existing.root_hash != sth.root_hash:
                return Equivocation(existing, sth, "same size, different root")
        return None

    def submit(self, sth: SignedTreeHead) -> Equivocation | None:
        conflict = self._local_conflict(sth)
        self.local.add(sth)
        for peer in self.peers:
            try:
                remote = peer.submit(sth)
            except Exception:
                continue  # a peer being unreachable must not stop detection elsewhere
            if remote is not None and conflict is None:
                conflict = remote
        return conflict

    def known(self) -> list[SignedTreeHead]:
        heads = list(self.local.all())
        for peer in self.peers:
            try:
                heads += peer.known()
            except Exception:
                continue
        return heads


class MultiLogHub:
    """Gossip hub that federates *several* logs, keyed by public key.

    A ``log_id`` is a log's Ed25519 public key in hex -- self-authenticating, so
    the hub verifies each submitted STH against the key embedded in its own id.
    Detection is scoped **per log**: two different logs holding different roots
    at the same size is normal, not equivocation. Only divergence *within* one
    log's own signed heads proves a split view.
    """

    def __init__(self, store=None, allow_unknown: bool = False) -> None:
        from merkle_log.sth_store import InMemoryMultiLogSthStore

        self.store = store if store is not None else InMemoryMultiLogSthStore()
        self.allow_unknown = allow_unknown
        self._registered: set[str] = set(self.store.logs())

    def register(self, public_key: bytes) -> str:
        if len(public_key) != 32:
            raise ValueError("expected a 32-byte Ed25519 public key")
        log_id = public_key.hex()
        self._registered.add(log_id)
        return log_id

    def logs(self) -> list[str]:
        return sorted(self._registered)

    def submit(self, log_id: str, sth: SignedTreeHead) -> Equivocation | None:
        if log_id not in self._registered:
            if self.allow_unknown:
                self._registered.add(log_id)
            else:
                raise KeyError(f"log not registered: {log_id}")
        try:
            public_key = bytes.fromhex(log_id)
        except ValueError as exc:
            raise ValueError("invalid log_id (not hex)") from exc
        if not verify_sth_signature(
            public_key, sth.tree_size, sth.root_hash, sth.timestamp_ms, sth.signature
        ):
            raise ValueError("STH signature does not verify for this log")
        conflict: Equivocation | None = None
        for existing in self.store.get_by_size(log_id, sth.tree_size):
            if existing.root_hash != sth.root_hash:
                conflict = Equivocation(existing, sth, "same size, different root")
                break
        self.store.add(log_id, sth)
        return conflict

    def known(self, log_id: str) -> list[SignedTreeHead]:
        return self.store.all(log_id)

    def conflicts(self, log_id: str | None = None) -> list[tuple]:
        ids = [log_id] if log_id is not None else self.logs()
        out: list[tuple] = []
        for lid in ids:
            by_size: dict[int, SignedTreeHead] = {}
            for s in self.store.all(lid):
                prev = by_size.get(s.tree_size)
                if prev is not None and prev.root_hash != s.root_hash:
                    out.append((lid, Equivocation(prev, s, "same size, different root")))
                elif prev is None:
                    by_size[s.tree_size] = s
        return out
