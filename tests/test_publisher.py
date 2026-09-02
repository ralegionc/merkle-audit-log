"""Scheduled STH publication: fixed cadence, strictly monotonic timestamps, and
the auditor-side checks (backdating, staleness) that a publish cadence enables.
"""

import time

import pytest
from fastapi.testclient import TestClient

from auditor.auditor import Monitor, StaleHeadAlert, TamperAlert
from merkle_log import AuditLog, InMemoryStorage, Signer, verify_sth_signature
from merkle_log.api import create_app
from merkle_log.publisher import Publisher


def make_log(n=3):
    log = AuditLog(InMemoryStorage(), signer=Signer.generate())
    for i in range(n):
        log.append(f"e{i}".encode())
    return log


def test_publishes_only_when_cadence_elapses():
    clock = {"t": 1_000_000}
    pub = Publisher(make_log(), interval_ms=1000, now_fn=lambda: clock["t"])
    assert pub.current().timestamp_ms == 1_000_000
    assert pub.tick() is None
    clock["t"] += 999
    assert pub.tick() is None
    clock["t"] += 1
    second = pub.tick()
    assert second is not None and second.timestamp_ms == 1_001_000


def test_timestamps_strictly_monotonic_even_if_clock_rewinds():
    clock = {"t": 5000}
    pub = Publisher(make_log(), interval_ms=10, now_fn=lambda: clock["t"])
    a = pub.publish()
    clock["t"] = 1  # wall clock jumps backwards
    b = pub.publish()
    assert b.timestamp_ms == a.timestamp_ms + 1
    log = pub._log
    assert verify_sth_signature(
        log.public_key_bytes(), b.tree_size, b.root_hash, b.timestamp_ms, b.signature
    )


def test_api_serves_stable_published_head_with_interval():
    log = make_log()
    clock = {"t": 42}
    client = TestClient(create_app(log, publisher=Publisher(log, 1000, now_fn=lambda: clock["t"])))
    body = client.get("/sth").json()
    assert body["interval_ms"] == 1000
    assert body["timestamp_ms"] == 42
    # served head is stable between ticks
    assert client.get("/sth").json()["timestamp_ms"] == 42


def test_background_thread_runs_and_stops():
    pub = Publisher(make_log(), interval_ms=10).start()
    time.sleep(0.05)
    t1 = pub.current().timestamp_ms
    time.sleep(0.05)
    t2 = pub.current().timestamp_ms
    pub.stop()
    assert t2 >= t1  # monotonic


def test_monitor_detects_backdated_timestamp():
    log = make_log()
    pk = log.public_key_bytes()
    seq = iter(
        [log.signed_tree_head(timestamp_ms=5000), log.signed_tree_head(timestamp_ms=4000)]
    )
    mon = Monitor(pk, lambda: next(seq), lambda a, b: [])
    mon.poll()
    with pytest.raises(TamperAlert):
        mon.poll()


def test_monitor_flags_stale_head():
    log = make_log()
    old = log.signed_tree_head(timestamp_ms=0)
    mon = Monitor(
        log.public_key_bytes(), lambda: old, lambda a, b: [], max_age_ms=1000, now_fn=lambda: 10_000
    )
    with pytest.raises(StaleHeadAlert):
        mon.poll()


def test_monitor_accepts_fresh_head():
    log = make_log()
    fresh = log.signed_tree_head(timestamp_ms=9500)
    mon = Monitor(
        log.public_key_bytes(),
        lambda: fresh,
        lambda a, b: [],
        max_age_ms=1000,
        now_fn=lambda: 10_000,
    )
    mon.poll()  # 500 ms old <= 1000 ms budget
