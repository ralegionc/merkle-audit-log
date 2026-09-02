"""Independent auditor / monitor for a Merkle audit log.

A transparency log is only as trustworthy as the parties watching it. This
monitor runs *outside* the log server. On each poll it:

  1. Fetches the current Signed Tree Head (STH) and checks its signature.
  2. Confirms the log never shrank and never changed a root without growing.
  3. Requests a consistency proof from the last verified size to the new size
     and verifies the log only appended.

With an optional STH store and gossip hub it also detects **split views**: if
the log shows a different history to another auditor, pooling the signed heads
exposes the equivocation. Tampering raises ``TamperAlert``; equivocation raises
``SplitViewAlert``.

The verification core takes plain callables for fetching data, so it can be
driven by real HTTP (the CLI below) or by an in-process test client.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from merkle_log.crypto import SignedTreeHead, verify_sth_signature
from merkle_log.tree import verify_consistency

from .gossip import Equivocation, SplitViewAlert

FetchSTH = Callable[[], SignedTreeHead]
FetchConsistency = Callable[[int, int], list[bytes]]


class TamperAlert(Exception):
    """Raised when the log fails a cryptographic check."""


class StaleHeadAlert(Exception):
    """Raised when a published head is older than the allowed cadence age."""


class Monitor:
    def __init__(
        self,
        public_key: bytes,
        fetch_sth: FetchSTH,
        fetch_consistency: FetchConsistency,
        on_alert: Callable[[str], None] | None = None,
        sth_store=None,
        gossip=None,
        max_age_ms=None,
        now_fn=None,
    ) -> None:
        self.public_key = public_key
        self.fetch_sth = fetch_sth
        self.fetch_consistency = fetch_consistency
        self.on_alert = on_alert or (lambda msg: None)
        self.sth_store = sth_store
        self.gossip = gossip
        self.max_age_ms = max_age_ms
        self._now = now_fn or (lambda: int(time.time() * 1000))
        self.last_verified: SignedTreeHead | None = None

    def _alert(self, msg: str) -> None:
        self.on_alert(msg)
        raise TamperAlert(msg)

    def _split_alert(self, evidence: Equivocation) -> None:
        self.on_alert(str(SplitViewAlert(evidence)))
        raise SplitViewAlert(evidence)

    def poll(self) -> SignedTreeHead:
        sth = self.fetch_sth()

        if not verify_sth_signature(
            self.public_key, sth.tree_size, sth.root_hash, sth.timestamp_ms, sth.signature
        ):
            self._alert(f"invalid STH signature at size {sth.tree_size}")

        if self.max_age_ms is not None:
            age = self._now() - sth.timestamp_ms
            if age > self.max_age_ms:
                raise StaleHeadAlert(
                    f"stale head: age {age}ms > max {self.max_age_ms}ms (size {sth.tree_size})"
                )

        prev = self.last_verified
        if prev is not None:
            if sth.timestamp_ms < prev.timestamp_ms:
                self._alert(
                    f"STH timestamp moved backwards: {prev.timestamp_ms} -> {sth.timestamp_ms}"
                )
            if sth.tree_size < prev.tree_size:
                self._alert(f"log shrank: {prev.tree_size} -> {sth.tree_size}")
            elif sth.tree_size == prev.tree_size:
                if sth.root_hash != prev.root_hash:
                    self._alert(f"root changed without growth at size {sth.tree_size}")
            else:
                proof = self.fetch_consistency(prev.tree_size, sth.tree_size)
                if not verify_consistency(
                    prev.tree_size, sth.tree_size, prev.root_hash, sth.root_hash, proof
                ):
                    self._alert(
                        f"consistency proof failed {prev.tree_size} -> {sth.tree_size}"
                    )

        self.last_verified = sth

        # --- persistence + gossip-based split-view detection ------------- #
        if self.sth_store is not None:
            self.sth_store.add(sth)
        if self.gossip is not None:
            conflict = self.gossip.submit(sth)
            if conflict is not None:
                self._split_alert(conflict)
            self._cross_check(sth)

        return sth

    def _cross_check(self, my_sth: SignedTreeHead) -> None:
        """Compare every pooled head against our own current head."""
        others: list[SignedTreeHead] = list(self.gossip.known())
        if self.sth_store is not None:
            others += self.sth_store.all()

        seen = set()
        for o in others:
            key = (o.tree_size, o.root_hash)
            if key in seen:
                continue
            seen.add(key)
            if not verify_sth_signature(
                self.public_key, o.tree_size, o.root_hash, o.timestamp_ms, o.signature
            ):
                continue  # ignore anything not signed by this log
            if o.tree_size == my_sth.tree_size:
                if o.root_hash != my_sth.root_hash:
                    self._split_alert(Equivocation(o, my_sth, "same size, different root"))
            elif o.tree_size < my_sth.tree_size:
                proof = self.fetch_consistency(o.tree_size, my_sth.tree_size)
                if not verify_consistency(
                    o.tree_size, my_sth.tree_size, o.root_hash, my_sth.root_hash, proof
                ):
                    self._split_alert(
                        Equivocation(o, my_sth, "observed head not consistent with local head")
                    )


def http_fetchers(client) -> tuple[FetchSTH, FetchConsistency]:
    """Build fetch callables from an httpx-style client (has .get)."""

    def fetch_sth() -> SignedTreeHead:
        j = client.get("/sth").json()
        return SignedTreeHead(
            j["tree_size"],
            bytes.fromhex(j["root"]),
            j["timestamp_ms"],
            bytes.fromhex(j["signature"]),
        )

    def fetch_consistency(first: int, second: int) -> list[bytes]:
        j = client.get("/proofs/consistency", params={"first": first}).json()
        return [bytes.fromhex(h) for h in j["proof"]]

    return fetch_sth, fetch_consistency


def _serve_in_thread(app, host: str, port: int):  # pragma: no cover - CLI glue
    import threading

    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    return server


def main() -> None:  # pragma: no cover - CLI glue
    import argparse

    import httpx

    from merkle_log.sth_store import SqliteSthStore

    from .gossip import HttpGossipClient

    parser = argparse.ArgumentParser(description="Audit a Merkle audit log server.")
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--gossip", default=None, help="gossip hub URL for split-view detection")
    parser.add_argument("--state", default=None, help="SQLite path to persist observed STHs")
    parser.add_argument("--peer", action="append", default=[], help="peer auditor URL (repeatable)")
    parser.add_argument("--serve", type=int, default=None, help="port to serve as a peer node")
    parser.add_argument("--max-age-ms", type=int, default=None, help="stale-head threshold")
    parser.add_argument("--multi-log", action="store_true", help="hub federates multiple logs")
    parser.add_argument("--node-url", default=None, help="run as a self-organizing gossip node")
    parser.add_argument("--node-port", type=int, default=None, help="port to bind the node server")
    parser.add_argument("--seed", action="append", default=[], help="seed peer URL (repeatable)")
    parser.add_argument("--sync-interval", type=float, default=2.0, help="anti-entropy secs")
    args = parser.parse_args()

    client = httpx.Client(base_url=args.url, timeout=10.0, trust_env=False)
    public_key = bytes.fromhex(client.get("/public-key").json()["public_key"])
    fetch_sth, fetch_consistency = http_fetchers(client)

    import threading

    from merkle_log.sth_store import InMemorySthStore

    from .gossip import GossipHub, MeshGossip

    sth_store = SqliteSthStore(args.state) if args.state else None
    gossip = None
    if args.node_url:
        from .node import GossipNode, HttpPeerClient
        from .node_api import create_node_app

        node = GossipNode(
            public_key, args.node_url, seeds=args.seed,
            on_conflict=lambda ev: print(f"[SPLIT-VIEW DETECTED] {SplitViewAlert(ev)}", flush=True),
        )
        if args.node_port is not None:
            _serve_in_thread(create_node_app(node), "0.0.0.0", args.node_port)
        _clients: dict = {}

        def _peer(url):
            if url not in _clients:
                _clients[url] = HttpPeerClient(
                    httpx.Client(base_url=url, timeout=10.0, trust_env=False)
                )
            return _clients[url]

        def _sync_loop():
            while True:
                try:
                    node.sync_round(_peer)
                except Exception:
                    pass
                time.sleep(args.sync_interval)

        threading.Thread(target=_sync_loop, daemon=True).start()
        gossip = node
    elif args.peer or args.serve is not None:
        local = InMemorySthStore()
        if args.serve is not None:
            # expose our store to peers as a GossipHub-backed peer server
            from .hub_api import create_hub_app

            _serve_in_thread(create_hub_app(GossipHub(public_key, local)), "0.0.0.0", args.serve)
        peers = [
            HttpGossipClient(httpx.Client(base_url=u, timeout=10.0, trust_env=False))
            for u in args.peer
        ]
        gossip = MeshGossip(public_key, local_store=local, peers=peers)
    elif args.gossip:
        hub_client = httpx.Client(base_url=args.gossip, timeout=10.0, trust_env=False)
        if args.multi_log:
            gossip = HttpGossipClient(hub_client, log_id=public_key.hex(), public_key=public_key)
            gossip.register()
        else:
            gossip = HttpGossipClient(hub_client)

    monitor = Monitor(
        public_key,
        fetch_sth,
        fetch_consistency,
        on_alert=lambda m: print(f"[ALERT] {m}", flush=True),
        sth_store=sth_store,
        gossip=gossip,
        max_age_ms=args.max_age_ms,
    )
    label = args.url + (f" (gossip {args.gossip})" if args.gossip else "")
    print(f"auditing {label} every {args.interval}s (Ctrl-C to stop)", flush=True)
    while True:
        try:
            sth = monitor.poll()
            print(
                f"[ok] verified size={sth.tree_size} root={sth.root_hash.hex()[:16]}...",
                flush=True,
            )
        except SplitViewAlert as exc:
            print(f"[SPLIT-VIEW DETECTED] {exc}", flush=True)
        except StaleHeadAlert as exc:
            print(f"[STALE HEAD] {exc}", flush=True)
        except TamperAlert as exc:
            print(f"[TAMPER DETECTED] {exc}", flush=True)
        except Exception as exc:  # network hiccups etc.
            print(f"[warn] {exc}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":  # pragma: no cover
    main()
