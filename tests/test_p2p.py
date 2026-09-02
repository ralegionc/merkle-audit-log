"""Peer-to-peer gossip: split-view detection with no central hub."""

import pytest
from fastapi.testclient import TestClient

from auditor.auditor import Monitor, SplitViewAlert, http_fetchers
from auditor.gossip import GossipHub, MeshGossip
from merkle_log import AuditLog, InMemorySthStore, InMemoryStorage, Signer
from merkle_log.api import create_app


def forked(signer, n=5):
    a = AuditLog(InMemoryStorage(), signer=signer)
    b = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(n):
        a.append(f"A{i}".encode())
        b.append(f"B{i}".encode())
    return a, b


def mesh_monitor_for(client, store, peers, pk):
    return Monitor(
        pk, *http_fetchers(client),
        sth_store=store, gossip=MeshGossip(pk, store, peers=peers),
    )


def mesh_monitor(log, store, peers, pk):
    return Monitor(
        pk, *http_fetchers(TestClient(create_app(log))),
        sth_store=store, gossip=MeshGossip(pk, store, peers=peers),
    )


def test_mesh_detects_split_view_without_a_hub():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    fork_a, fork_b = forked(signer, 5)
    store_a = InMemorySthStore()
    store_b = InMemorySthStore()
    node_a, node_b = GossipHub(pk, store_a), GossipHub(pk, store_b)

    mon_a = mesh_monitor(fork_a, store_a, [node_b], pk)
    mon_b = mesh_monitor(fork_b, store_b, [node_a], pk)

    mon_a.poll()  # A pushes its head to B's node
    with pytest.raises(SplitViewAlert):
        mon_b.poll()  # B's fork collides with A's head at B's own node


def test_mesh_no_false_positive_on_same_history():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    log = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        log.append(f"e{i}".encode())
    client = TestClient(create_app(log))
    store_a, store_b = InMemorySthStore(), InMemorySthStore()
    node_a, node_b = GossipHub(pk, store_a), GossipHub(pk, store_b)
    mon_a = mesh_monitor_for(client, store_a, [node_b], pk)
    mon_b = mesh_monitor_for(client, store_b, [node_a], pk)
    mon_a.poll()
    log.append(b"e5")
    log.append(b"e6")
    mon_b.poll()
    mon_a.poll()


def test_mesh_tolerates_unreachable_peer():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    log = AuditLog(InMemoryStorage(), signer=signer)
    log.append(b"x")

    class DeadPeer:
        def submit(self, sth):
            raise ConnectionError("peer down")

        def known(self):
            raise ConnectionError("peer down")

    store = InMemorySthStore()
    mon = Monitor(
        pk, *http_fetchers(TestClient(create_app(log))),
        sth_store=store, gossip=MeshGossip(pk, store, [DeadPeer()]),
    )
    mon.poll()  # a dead peer must not break local auditing
    assert len(store) == 1
