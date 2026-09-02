"""Append-only storage backends for the audit log.

Two implementations share one interface: an in-memory store (fast, for tests)
and a SQLite store (durable). Both assign contiguous, gap-free indices and are
safe under concurrent appends.

The SQLite backend also exposes a deliberate ``raw_tamper_set_data`` hook. It
simulates an attacker with direct database access rewriting history -- exactly
the threat this whole system is designed to make detectable. Nothing in the
normal API can mutate a stored entry.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    index: int
    data: bytes
    leaf_hash: bytes
    timestamp_ms: int


def _now_ms() -> int:
    return int(time.time() * 1000)


class InMemoryStorage:
    """Volatile append-only storage backed by a Python list."""

    def __init__(self) -> None:
        self._entries: list[Entry] = []
        self._lock = threading.Lock()

    def append(self, data: bytes, leaf_hash: bytes, timestamp_ms: int | None = None) -> int:
        ts = _now_ms() if timestamp_ms is None else timestamp_ms
        with self._lock:
            index = len(self._entries)
            self._entries.append(Entry(index, data, leaf_hash, ts))
            return index

    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def get(self, index: int) -> Entry:
        with self._lock:
            if index < 0 or index >= len(self._entries):
                raise IndexError(index)
            return self._entries[index]

    def leaf_hashes(self) -> list[bytes]:
        with self._lock:
            return [e.leaf_hash for e in self._entries]

    def entries(self, start: int, end: int) -> list[Entry]:
        with self._lock:
            return list(self._entries[start:end])

    def raw_tamper_set_data(self, index: int, data: bytes) -> None:
        """Test-only: overwrite stored data without touching the leaf hash."""
        with self._lock:
            e = self._entries[index]
            self._entries[index] = Entry(e.index, data, e.leaf_hash, e.timestamp_ms)


class SqliteStorage:
    """Durable append-only storage backed by SQLite."""

    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS entries ("
            "  idx INTEGER PRIMARY KEY,"
            "  data BLOB NOT NULL,"
            "  leaf_hash BLOB NOT NULL,"
            "  timestamp_ms INTEGER NOT NULL"
            ")"
        )
        self._conn.commit()
        self._lock = threading.Lock()

    def append(self, data: bytes, leaf_hash: bytes, timestamp_ms: int | None = None) -> int:
        ts = _now_ms() if timestamp_ms is None else timestamp_ms
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(idx) + 1, 0) FROM entries").fetchone()
            index = row[0]
            self._conn.execute(
                "INSERT INTO entries (idx, data, leaf_hash, timestamp_ms) VALUES (?, ?, ?, ?)",
                (index, data, leaf_hash, ts),
            )
            self._conn.commit()
            return index

    def size(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]

    def get(self, index: int) -> Entry:
        with self._lock:
            row = self._conn.execute(
                "SELECT idx, data, leaf_hash, timestamp_ms FROM entries WHERE idx = ?",
                (index,),
            ).fetchone()
        if row is None:
            raise IndexError(index)
        return Entry(row[0], bytes(row[1]), bytes(row[2]), row[3])

    def leaf_hashes(self) -> list[bytes]:
        with self._lock:
            rows = self._conn.execute("SELECT leaf_hash FROM entries ORDER BY idx").fetchall()
        return [bytes(r[0]) for r in rows]

    def entries(self, start: int, end: int) -> list[Entry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT idx, data, leaf_hash, timestamp_ms FROM entries "
                "WHERE idx >= ? AND idx < ? ORDER BY idx",
                (start, end),
            ).fetchall()
        return [Entry(r[0], bytes(r[1]), bytes(r[2]), r[3]) for r in rows]

    def raw_tamper_set_data(self, index: int, data: bytes) -> None:
        """Simulate an attacker editing history directly in the database."""
        with self._lock:
            self._conn.execute("UPDATE entries SET data = ? WHERE idx = ?", (data, index))
            self._conn.commit()

    def close(self) -> None:
        self._conn.close()
