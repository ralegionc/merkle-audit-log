"""Self-organizing gossip: peer discovery + anti-entropy reconciliation.

The :class:`MeshGossip` in ``gossip.py`` needs a fixed peer list. A real network
can't assume that -- monitors come and go, and nobody has the full roster. A
:class:`GossipNode` fixes both gaps:

  * **Peer discovery.** A node starts knowing only a few *seeds*. Every gossip
    exchange also swaps membership lists, so the node transitively learns the
    rest of the network. No node needs the full peer list up front.

  * **Anti-entropy.** Each round is push-pull: a node hands a peer the signed
    heads it has seen and pulls back the peer's heads, merging both stores. A
    head observed anywhere epidemically reaches everywhere within a few rounds --
    so a split view is caught even between two nodes that never peer directly.

Detection happens on ingest: merging a divergent head into a node's store fires
the same equivocation check the hub uses. The transport is abstracted behind a
tiny peer-client protocol, so the logic is driven identically by in-process
objects (tests) or real HTTP (`node_api`).
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from merkle_log.crypto import SignedTreeHead

from .gossip import Equivocation, GossipHub


class PeerDirectory:
    """Thread-safe membership set of peer URLs (never including self)."""

    def __init__(self, self_url: str, seeds: list[str] | None = None) -> None:
        self._self = self_url
        self._peers: set[str] = set()
        self._lock = threading.Lock()
        if seeds:
            self.add_many(seeds)

    def add(self, url: str) -> None:
        if url and url != self._self:
            with self._lock:
                self._peers.add(url)

    def add_many(self, urls: list[str]) -> None:
        for u in urls:
            self.add(u)

    def all(self) -> list[str]:
        with self._lock:
            return sorted(self._peers)

    def __len__(self) -> int:
        with self._lock:
            return len(self._peers)


@dataclass
class GossipSnapshot:
    """What a node reveals in a gossip exchange: its peers and its known heads."""

    peers: list[str]
    sths: list[SignedTreeHead]


class GossipNode:
    """A self-organizing gossip participant: membership + anti-entropy + detection."""

    def __init__(
        self,
        public_key: bytes,
        self_url: str,
        hub: GossipHub | None = None,
        seeds: list[str] | None = None,
        on_conflict: Callable[[Equivocation], None] | None = None,
    ) -> None:
        self.public_key = public_key
        self.self_url = self_url
        self.hub = hub if hub is not None else GossipHub(public_key)
        self.directory = PeerDirectory(self_url, seeds)
        self.on_conflict = on_conflict or (lambda ev: None)
        self._conflicts: list[Equivocation] = []
        self._lock = threading.Lock()

    # -- gossip interface (also satisfies Monitor's gossip contract) -------- #

    def submit(self, sth: SignedTreeHead) -> Equivocation | None:
        """Record a locally-observed head (from this node's own log monitor)."""
        return self._ingest(sth)

    def observe(self, sth: SignedTreeHead) -> Equivocation | None:
        return self._ingest(sth)

    def known(self) -> list[SignedTreeHead]:
        return self.hub.known()

    def _ingest(self, sth: SignedTreeHead) -> Equivocation | None:
        try:
            ev = self.hub.submit(sth)
        except ValueError:
            return None  # not signed by this log -> ignore
        if ev is not None:
            with self._lock:
                self._conflicts.append(ev)
            self.on_conflict(ev)
        return ev

    def conflicts(self) -> list[Equivocation]:
        with self._lock:
            return list(self._conflicts)

    # -- server side of an exchange ---------------------------------------- #

    def snapshot(self) -> GossipSnapshot:
        return GossipSnapshot(self.directory.all(), self.hub.known())

    def handle_gossip(
        self, from_url: str, incoming: list[SignedTreeHead] | None = None
    ) -> GossipSnapshot:
        """Peer contacted us: learn the caller, ingest pushed heads, return ours."""
        self.directory.add(from_url)
        for sth in incoming or []:
            self._ingest(sth)
        return self.snapshot()

    # -- client side of an exchange ---------------------------------------- #

    def sync_round(self, make_client: Callable[[str], PeerClient]) -> list[Equivocation]:
        """One anti-entropy + discovery round against every known peer."""
        for url in self.directory.all():
            try:
                client = make_client(url)
                snap = client.gossip(self.self_url, self.hub.known())
            except Exception:
                continue  # an unreachable peer must not stall the rest
            self.directory.add_many(snap.peers)  # discovery
            for sth in snap.sths:
                self._ingest(sth)  # anti-entropy + detection
        return self.conflicts()


class PeerClient:
    """Protocol: something that can perform a push-pull gossip with a peer."""

    def gossip(  # pragma: no cover
        self, from_url: str, sths: list[SignedTreeHead]
    ) -> GossipSnapshot:
        raise NotImplementedError


class InProcessPeerClient(PeerClient):
    """Drives a peer :class:`GossipNode` directly, no network (for tests/demos)."""

    def __init__(self, node: GossipNode) -> None:
        self._node = node

    def gossip(self, from_url: str, sths: list[SignedTreeHead]) -> GossipSnapshot:
        return self._node.handle_gossip(from_url, list(sths))


class HttpPeerClient(PeerClient):
    """Drives a remote peer over HTTP (see :func:`auditor.node_api.create_node_app`)."""

    def __init__(self, client) -> None:  # httpx-style client bound to the peer base_url
        self._c = client

    def gossip(self, from_url: str, sths: list[SignedTreeHead]) -> GossipSnapshot:
        from merkle_log.crypto import sth_from_dict, sth_to_dict

        payload = {"from_url": from_url, "sths": [sth_to_dict(s) for s in sths]}
        r = self._c.post("/gossip", json=payload).json()
        return GossipSnapshot(r["peers"], [sth_from_dict(d) for d in r["sths"]])
