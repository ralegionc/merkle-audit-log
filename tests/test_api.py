"""Integration tests over the HTTP API using FastAPI's TestClient.

Every proof returned by the server is verified *client-side*, exactly as an
external auditor would -- the server is never trusted to mark its own homework.
"""

import base64

import pytest
from fastapi.testclient import TestClient

from merkle_log import (
    AuditLog,
    InMemoryStorage,
    Signer,
    verify_consistency,
    verify_inclusion,
    verify_sth_signature,
)
from merkle_log.api import create_app


@pytest.fixture()
def client():
    log = AuditLog(InMemoryStorage(), signer=Signer.generate())
    return TestClient(create_app(log))


def test_health_and_append(client):
    assert client.get("/health").json()["tree_size"] == 0
    r = client.post("/entries", json={"data": "user=alice action=login"})
    assert r.status_code == 201
    body = r.json()
    assert body["leaf_index"] == 0 and body["tree_size"] == 1
    assert client.get("/health").json()["tree_size"] == 1


def test_sth_signature_verifies(client):
    for i in range(3):
        client.post("/entries", json={"data": f"e{i}"})
    s = client.get("/sth").json()
    assert verify_sth_signature(
        bytes.fromhex(s["public_key"]),
        s["tree_size"],
        bytes.fromhex(s["root"]),
        s["timestamp_ms"],
        bytes.fromhex(s["signature"]),
    )


def test_inclusion_proof_verifies_clientside(client):
    for i in range(10):
        client.post("/entries", json={"data": f"e{i}"})
    p = client.get("/proofs/inclusion", params={"leaf_index": 7}).json()
    assert verify_inclusion(
        p["leaf_index"],
        p["tree_size"],
        bytes.fromhex(p["leaf_hash"]),
        [bytes.fromhex(h) for h in p["proof"]],
        bytes.fromhex(p["root"]),
    )


def test_consistency_proof_verifies_clientside(client):
    for i in range(5):
        client.post("/entries", json={"data": f"e{i}"})
    s1 = client.get("/sth").json()
    for i in range(5, 12):
        client.post("/entries", json={"data": f"e{i}"})
    cp = client.get("/proofs/consistency", params={"first": s1["tree_size"]}).json()
    assert verify_consistency(
        s1["tree_size"],
        cp["second_size"],
        bytes.fromhex(s1["root"]),
        bytes.fromhex(cp["root"]),
        [bytes.fromhex(h) for h in cp["proof"]],
    )


def test_bad_inputs(client):
    client.post("/entries", json={"data": "x"})
    assert client.get("/proofs/inclusion", params={"leaf_index": 99}).status_code == 404
    assert client.post("/entries", json={}).status_code == 400
    assert client.post("/entries", json={"data_base64": "!!nope!!"}).status_code == 400


def test_binary_entry_roundtrips_through_base64(client):
    raw = bytes(range(256))
    client.post("/entries", json={"data_base64": base64.b64encode(raw).decode()})
    e = client.get("/entries/0").json()
    assert base64.b64decode(e["data_base64"]) == raw
