"""End-to-end split-view detection: two auditors + a gossip hub over HTTP catch
a log equivocation that neither auditor could detect alone.
"""

import pytest
from fastapi.testclient import TestClient

from auditor.auditor import Monitor, SplitViewAlert, http_fetchers
from auditor.gossip import GossipHub, HttpGossipClient
from auditor.hub_api import create_hub_app
from merkle_log import AuditLog, InMemorySthStore, InMemoryStorage, Signer
from merkle_log.api import create_app
from merkle_log.crypto import sth_to_dict


def forked(signer, n=6):
    a = AuditLog(InMemoryStorage(), signer=signer)
    b = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(n):
        a.append(f"A{i}".encode())
        b.append(f"B{i}".encode())
    return a, b


def monitor_for(log_client, hub_client, pk):
    fetch_sth, fetch_cons = http_fetchers(log_client)
    return Monitor(
        pk, fetch_sth, fetch_cons,
        sth_store=InMemorySthStore(), gossip=HttpGossipClient(hub_client),
    )


def test_two_auditors_detect_split_view():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    fork_a, fork_b = forked(signer, 6)
    client_a, client_b = TestClient(create_app(fork_a)), TestClient(create_app(fork_b))
    hub = TestClient(create_hub_app(GossipHub(pk)))

    mon_a = monitor_for(client_a, hub, pk)
    mon_b = monitor_for(client_b, hub, pk)

    mon_a.poll()  # auditor A gossips fork A's head; no conflict yet
    with pytest.raises(SplitViewAlert) as exc:  # auditor B sees fork B -> caught
        mon_b.poll()

    ev = exc.value.evidence
    assert ev.a.tree_size == ev.b.tree_size == 6
    assert ev.a.root_hash != ev.b.root_hash
    assert hub.get("/conflicts").json()["conflicts"]


def test_no_false_positive_for_auditors_on_same_fork():
    signer = Signer.generate()
    pk = signer.public_key_bytes()
    log = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(5):
        log.append(f"e{i}".encode())
    client = TestClient(create_app(log))
    hub = TestClient(create_hub_app(GossipHub(pk)))

    m1, m2 = monitor_for(client, hub, pk), monitor_for(client, hub, pk)
    m1.poll()
    log.append(b"e5")
    log.append(b"e6")
    m2.poll()  # different size, same history -> consistency cross-check passes
    m1.poll()


def test_hub_endpoint_rejects_foreign_sth():
    signer = Signer.generate()
    hub = TestClient(create_hub_app(GossipHub(signer.public_key_bytes())))
    foreign = AuditLog(InMemoryStorage(), signer=Signer.generate())
    foreign.append(b"x")
    r = hub.post("/sths", json=sth_to_dict(foreign.signed_tree_head()))
    assert r.status_code == 400
