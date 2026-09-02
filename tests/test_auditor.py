"""Tests for the independent auditor: it must accept honest growth and raise on
any tampering -- bad signature, in-place rewrite, or a broken append chain.
"""

import pytest
from fastapi.testclient import TestClient

from auditor.auditor import Monitor, TamperAlert, http_fetchers
from merkle_log import AuditLog, InMemoryStorage, Signer, hash_leaf
from merkle_log.api import create_app


def make():
    log = AuditLog(InMemoryStorage(), signer=Signer.generate())
    client = TestClient(create_app(log))
    pk = bytes.fromhex(client.get("/public-key").json()["public_key"])
    fetch_sth, fetch_cons = http_fetchers(client)
    return log, pk, fetch_sth, fetch_cons


def test_monitor_accepts_honest_growth():
    log, pk, fsth, fcons = make()
    mon = Monitor(pk, fsth, fcons)
    for _ in range(3):
        log.append(b"x")
        mon.poll()
    for _ in range(5):
        log.append(b"y")
    sth = mon.poll()
    assert sth.tree_size == 8


def test_monitor_detects_bad_signature():
    log, pk, fsth, fcons = make()
    log.append(b"x")
    mon = Monitor(Signer.generate().public_key_bytes(), fsth, fcons)
    with pytest.raises(TamperAlert):
        mon.poll()


def test_monitor_detects_in_place_rewrite():
    log, pk, fsth, fcons = make()
    for i in range(5):
        log.append(f"e{i}".encode())
    mon = Monitor(pk, fsth, fcons)
    mon.poll()  # verified at size 5
    log._tree._tamper_leaf(2, hash_leaf(b"forged"))  # same size, different root
    with pytest.raises(TamperAlert):
        mon.poll()


def test_monitor_detects_rewrite_then_grow():
    log, pk, fsth, fcons = make()
    for i in range(4):
        log.append(f"e{i}".encode())
    mon = Monitor(pk, fsth, fcons)
    mon.poll()
    log._tree._tamper_leaf(1, hash_leaf(b"forged"))  # rewrite history...
    log.append(b"e4")
    log.append(b"e5")  # ...then append; consistency proof must fail
    with pytest.raises(TamperAlert):
        mon.poll()
