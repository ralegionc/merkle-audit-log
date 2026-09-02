"""Multi-log federation: one hub watches many logs, keyed by public key, with
split-view detection scoped strictly per log.
"""

import pytest
from fastapi.testclient import TestClient

from auditor.auditor import Monitor, SplitViewAlert, http_fetchers
from auditor.gossip import HttpGossipClient, MultiLogHub
from auditor.hub_api import create_multi_hub_app
from merkle_log import AuditLog, InMemoryStorage, Signer
from merkle_log.api import create_app
from merkle_log.crypto import sth_to_dict
from merkle_log.sth_store import InMemoryMultiLogSthStore, SqliteMultiLogSthStore


def two_logs(n=5):
    s1, s2 = Signer.generate(), Signer.generate()
    l1a = AuditLog(InMemoryStorage(), signer=s1)
    l1b = AuditLog(InMemoryStorage(), signer=s1)  # a fork of log 1
    l2 = AuditLog(InMemoryStorage(), signer=s2)  # a separate, honest log
    for i in range(n):
        l1a.append(f"A{i}".encode())
        l1b.append(f"B{i}".encode())
        l2.append(f"C{i}".encode())
    return s1, s2, l1a, l1b, l2


@pytest.mark.parametrize("store_cls", [InMemoryMultiLogSthStore, SqliteMultiLogSthStore])
def test_store_partitions_by_log(store_cls):
    s1, s2, l1a, _l1b, l2 = two_logs()
    store = store_cls()
    id1, id2 = s1.public_key_bytes().hex(), s2.public_key_bytes().hex()
    assert store.add(id1, l1a.signed_tree_head())
    assert store.add(id2, l2.signed_tree_head())
    assert len(store.get_by_size(id1, 5)) == 1
    assert len(store.get_by_size(id2, 5)) == 1
    assert sorted(store.logs()) == sorted([id1, id2])


def test_hub_detects_within_log_but_not_across_logs():
    s1, s2, l1a, l1b, l2 = two_logs()
    hub = MultiLogHub()
    id1 = hub.register(s1.public_key_bytes())
    id2 = hub.register(s2.public_key_bytes())
    assert hub.submit(id1, l1a.signed_tree_head()) is None
    assert hub.submit(id2, l2.signed_tree_head()) is None
    # log1 and log2 have different roots at the same size -> NOT a conflict.
    assert hub.conflicts() == []
    # log1 now equivocates under its own key.
    assert hub.submit(id1, l1b.signed_tree_head()) is not None
    conflicts = hub.conflicts()
    assert len(conflicts) == 1 and conflicts[0][0] == id1
    assert hub.conflicts(id2) == []


def test_hub_rejects_unregistered_and_wrong_key():
    s1, _s2, l1a, _l1b, _l2 = two_logs()
    hub = MultiLogHub()
    with pytest.raises(KeyError):
        hub.submit(s1.public_key_bytes().hex(), l1a.signed_tree_head())
    id1 = hub.register(s1.public_key_bytes())
    other = AuditLog(InMemoryStorage(), signer=Signer.generate())
    other.append(b"x")
    with pytest.raises(ValueError):
        hub.submit(id1, other.signed_tree_head())  # signed by a different key


def test_allow_unknown_auto_registers():
    s1, _s2, l1a, _l1b, _l2 = two_logs()
    hub = MultiLogHub(allow_unknown=True)
    assert hub.submit(s1.public_key_bytes().hex(), l1a.signed_tree_head()) is None
    assert s1.public_key_bytes().hex() in hub.logs()


def test_register_rejects_bad_key_length():
    with pytest.raises(ValueError):
        MultiLogHub().register(b"tooshort")


def test_multi_hub_api_scopes_conflicts():
    s1, s2, l1a, l1b, l2 = two_logs(6)
    hub = TestClient(create_multi_hub_app(MultiLogHub()))
    id1, id2 = s1.public_key_bytes().hex(), s2.public_key_bytes().hex()
    assert hub.post("/logs", json={"public_key": id1}).status_code == 201
    hub.post("/logs", json={"public_key": id2})
    hub.post(f"/logs/{id1}/sths", json=sth_to_dict(l1a.signed_tree_head()))
    hub.post(f"/logs/{id2}/sths", json=sth_to_dict(l2.signed_tree_head()))
    r = hub.post(f"/logs/{id1}/sths", json=sth_to_dict(l1b.signed_tree_head())).json()
    assert r["conflict"] is not None
    allc = hub.get("/conflicts").json()["conflicts"]
    assert len(allc) == 1 and allc[0]["log_id"] == id1
    assert hub.get(f"/logs/{id2}/conflicts").json()["conflicts"] == []


def test_multi_hub_api_rejects_unregistered_log():
    s1, _s2, l1a, _l1b, _l2 = two_logs()
    hub = TestClient(create_multi_hub_app(MultiLogHub()))
    body = sth_to_dict(l1a.signed_tree_head())
    r = hub.post(f"/logs/{s1.public_key_bytes().hex()}/sths", json=body)
    assert r.status_code == 404


def test_end_to_end_monitors_on_federated_hub():
    s1, s2, l1a, l1b, l2 = two_logs(6)
    hub = TestClient(create_multi_hub_app(MultiLogHub()))

    def monitor(log, signer):
        gossip = HttpGossipClient(
            hub, log_id=signer.public_key_bytes().hex(), public_key=signer.public_key_bytes()
        )
        gossip.register()
        return Monitor(
            signer.public_key_bytes(), *http_fetchers(TestClient(create_app(log))), gossip=gossip
        )

    m1a, m1b, m2 = monitor(l1a, s1), monitor(l1b, s1), monitor(l2, s2)
    m1a.poll()
    m2.poll()  # a different log at the same size must not trip log1's detection
    with pytest.raises(SplitViewAlert):
        m1b.poll()
