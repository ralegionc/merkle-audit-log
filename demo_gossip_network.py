"""Narrated demo: a self-organizing gossip network catches a split view between
two monitors that were never told about each other.

Run: ``python demo_gossip_network.py``

Four nodes form a chain A-B-C-D; each is seeded only with its neighbour. Nobody
has the full membership. Through repeated gossip they discover everyone, and a
divergent head observed at A epidemically reconciles with one at D -- exposing
the equivocation even though A and D never peer directly.
"""

from __future__ import annotations

from auditor.gossip import GossipHub
from auditor.node import GossipNode, InProcessPeerClient
from merkle_log import AuditLog, InMemoryStorage, Signer


def rule(title: str) -> None:
    print("\n" + "=" * 68 + f"\n{title}\n" + "=" * 68)


def main() -> None:
    signer = Signer.generate()
    pk = signer.public_key_bytes()

    topology = {"A": ["B"], "B": ["C"], "C": ["D"], "D": []}
    nodes = {u: GossipNode(pk, u, hub=GossipHub(pk), seeds=seeds) for u, seeds in topology.items()}
    make_client = lambda url: InProcessPeerClient(nodes[url])

    rule("1. A chain A-B-C-D; each node knows only its neighbour")
    for u, n in nodes.items():
        print(f"  {u} seeds: {n.directory.all()}")

    rule("2. Gossip rounds -> transitive peer discovery")
    for _ in range(4):
        for n in nodes.values():
            n.sync_round(make_client)
    for u, n in nodes.items():
        print(f"  {u} now knows: {n.directory.all()}")

    rule("3. The log equivocates: A sees one history, D sees another")
    f1 = AuditLog(InMemoryStorage(), signer=signer)
    f2 = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        f1.append(f"X{i}".encode())
        f2.append(f"Y{i}".encode())
    nodes["A"].observe(f1.signed_tree_head())
    nodes["D"].observe(f2.signed_tree_head())
    print("  A observed root", f1.root().hex()[:16], "...")
    print("  D observed root", f2.root().hex()[:16], "...  (same size, different root)")

    rule("4. Anti-entropy reconciles the heads -> everyone detects it")
    for r in range(1, 7):
        for n in nodes.values():
            n.sync_round(make_client)
        caught = sorted(u for u, n in nodes.items() if n.conflicts())
        if caught:
            print(f"  after round {r}: split view detected at {caught}")
            break
    caught = sorted(u for u, n in nodes.items() if n.conflicts())
    print(f"  final: detected at {caught} — A and D never peered directly.\n")


if __name__ == "__main__":
    main()
