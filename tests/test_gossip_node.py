"""Self-organizing gossip: transitive peer discovery + anti-entropy detection."""

import pytest
from fastapi.testclient import TestClient

from auditor.auditor import Monitor, SplitViewAlert, http_fetchers
from auditor.gossip import GossipHub
from auditor.node import GossipNode, InProcessPeerClient
from auditor.node_api import create_node_app
from merkle_log import AuditLog, InMemoryStorage, Signer
from merkle_log.api import create_app


def network(pk, topology):
    nodes = {u: GossipNode(pk, u, hub=GossipHub(pk), seeds=seeds) for u, seeds in topology.items()}
    return nodes, (lambda url: InProcessPeerClient(nodes[url]))


def run_rounds(nodes, make_client, rounds):
    for _ in range(rounds):
        for node in nodes.values():
            node.sync_round(make_client)


def test_transitive_peer_discovery_from_seeds_only():
    pk = Signer.generate().public_key_bytes()
    # a chain: each node is seeded only with the next
    nodes, mk = network(pk, {"A": ["B"], "B": ["C"], "C": ["D"], "D": []})
    run_rounds(nodes, mk, 4)
    assert set(nodes["A"].directory.all()) == {"B", "C", "D"}
    assert set(nodes["D"].directory.all()) == {"A", "B", "C"}


def test_anti_entropy_detects_split_view_between_non_peers():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    nodes, mk = network(pk, {"A": ["B"], "B": ["C"], "C": ["D"], "D": []})
    f1 = AuditLog(InMemoryStorage(), signer=signer)
    f2 = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        f1.append(f"X{i}".encode())
        f2.append(f"Y{i}".encode())
    # opposite ends of the chain observe divergent heads; they never peer directly
    nodes["A"].observe(f1.signed_tree_head())
    nodes["D"].observe(f2.signed_tree_head())
    run_rounds(nodes, mk, 6)
    assert any(node.conflicts() for node in nodes.values())


def test_no_false_positive_on_consistent_network():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    log = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        log.append(f"e{i}".encode())
    nodes, mk = network(pk, {"A": ["B"], "B": ["C"], "C": []})
    sth = log.signed_tree_head()
    for node in nodes.values():
        node.observe(sth)
    run_rounds(nodes, mk, 4)
    assert all(not node.conflicts() for node in nodes.values())


def test_node_ignores_foreign_signed_head():
    pk = Signer.generate().public_key_bytes()
    node = GossipNode(pk, "A", hub=GossipHub(pk))
    foreign = AuditLog(InMemoryStorage(), signer=Signer.generate())
    foreign.append(b"x")
    node.observe(foreign.signed_tree_head())
    assert len(node.known()) == 0


def test_node_api_push_pull_gossip_roundtrip():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    node = GossipNode(pk, "http://me", hub=GossipHub(pk), seeds=["http://x"])
    log = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(3):
        log.append(f"e{i}".encode())
    node.observe(log.signed_tree_head())
    client = TestClient(create_node_app(node))
    r = client.post("/gossip", json={"from_url": "http://peer", "sths": []}).json()
    assert "http://x" in r["peers"]           # discovery: caller learns our seed
    assert len(r["sths"]) == 1                 # anti-entropy: caller pulls our head
    assert "http://peer" in client.get("/peers").json()["peers"]  # we learned the caller


def test_monitor_uses_node_as_gossip_backend():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    fa = AuditLog(InMemoryStorage(), signer=signer)
    fb = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        fa.append(f"A{i}".encode())
        fb.append(f"B{i}".encode())
    node = GossipNode(pk, "A", hub=GossipHub(pk))
    Monitor(pk, *http_fetchers(TestClient(create_app(fa))), gossip=node).poll()
    with pytest.raises(SplitViewAlert):
        Monitor(pk, *http_fetchers(TestClient(create_app(fb))), gossip=node).poll()
