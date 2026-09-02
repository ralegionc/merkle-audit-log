"""Durable stores for observed Signed Tree Heads (STHs).

Auditors and the gossip hub must *remember* every STH they see -- across
restarts -- so that an equivocating log cannot escape detection simply by
waiting. Two heads with the same ``tree_size`` but different ``root_hash``,
both validly signed, are non-repudiable proof the log forked its history.

Distinct heads are keyed by ``(tree_size, root_hash)``: re-observing the same
head is idempotent, but a second *root* at a known size is always retained --
that divergence is the evidence.
"""

from __future__ import annotations

import sqlite3
import threading

from .crypto import SignedTreeHead


class InMemorySthStore:
    def __init__(self) -> None:
        self._by_key: dict[tuple[int, bytes], SignedTreeHead] = {}
        self._lock = threading.Lock()

    def add(self, sth: SignedTreeHead) -> bool:
        """Store an STH. Returns True if it was new."""
        key = (sth.tree_size, sth.root_hash)
        with self._lock:
            if key in self._by_key:
                return False
            self._by_key[key] = sth
            return True

    def get_by_size(self, tree_size: int) -> list[SignedTreeHead]:
        with self._lock:
            return [s for (sz, _), s in self._by_key.items() if sz == tree_size]

    def all(self) -> list[SignedTreeHead]:
        with self._lock:
            return sorted(self._by_key.values(), key=lambda s: s.tree_size)

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_key)


class SqliteSthStore:
    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS sths ("
            "  tree_size INTEGER NOT NULL,"
            "  root BLOB NOT NULL,"
            "  timestamp_ms INTEGER NOT NULL,"
            "  signature BLOB NOT NULL,"
            "  PRIMARY KEY (tree_size, root)"
            ")"
        )
        self._conn.commit()
        self._lock = threading.Lock()

    def add(self, sth: SignedTreeHead) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO sths (tree_size, root, timestamp_ms, signature) "
                "VALUES (?, ?, ?, ?)",
                (sth.tree_size, sth.root_hash, sth.timestamp_ms, sth.signature),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_by_size(self, tree_size: int) -> list[SignedTreeHead]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tree_size, root, timestamp_ms, signature FROM sths WHERE tree_size = ?",
                (tree_size,),
            ).fetchall()
        return [SignedTreeHead(r[0], bytes(r[1]), r[2], bytes(r[3])) for r in rows]

    def all(self) -> list[SignedTreeHead]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tree_size, root, timestamp_ms, signature FROM sths ORDER BY tree_size"
            ).fetchall()
        return [SignedTreeHead(r[0], bytes(r[1]), r[2], bytes(r[3])) for r in rows]

    def __len__(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM sths").fetchone()[0]

    def close(self) -> None:
        self._conn.close()


class InMemoryMultiLogSthStore:
    """In-memory STH store partitioned by ``log_id`` (a log's public key hex)."""

    def __init__(self) -> None:
        self._by_log: dict[str, InMemorySthStore] = {}
        self._lock = threading.Lock()

    def _store(self, log_id: str) -> InMemorySthStore:
        with self._lock:
            return self._by_log.setdefault(log_id, InMemorySthStore())

    def add(self, log_id: str, sth: SignedTreeHead) -> bool:
        return self._store(log_id).add(sth)

    def get_by_size(self, log_id: str, tree_size: int) -> list[SignedTreeHead]:
        return self._store(log_id).get_by_size(tree_size)

    def all(self, log_id: str) -> list[SignedTreeHead]:
        return self._store(log_id).all()

    def logs(self) -> list[str]:
        with self._lock:
            return sorted(self._by_log)


class SqliteMultiLogSthStore:
    """Durable STH store partitioned by ``log_id``, one SQLite table."""

    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS sths ("
            "  log_id TEXT NOT NULL,"
            "  tree_size INTEGER NOT NULL,"
            "  root BLOB NOT NULL,"
            "  timestamp_ms INTEGER NOT NULL,"
            "  signature BLOB NOT NULL,"
            "  PRIMARY KEY (log_id, tree_size, root)"
            ")"
        )
        self._conn.commit()
        self._lock = threading.Lock()

    def add(self, log_id: str, sth: SignedTreeHead) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO sths (log_id, tree_size, root, timestamp_ms, signature) "
                "VALUES (?, ?, ?, ?, ?)",
                (log_id, sth.tree_size, sth.root_hash, sth.timestamp_ms, sth.signature),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_by_size(self, log_id: str, tree_size: int) -> list[SignedTreeHead]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tree_size, root, timestamp_ms, signature FROM sths "
                "WHERE log_id = ? AND tree_size = ?",
                (log_id, tree_size),
            ).fetchall()
        return [SignedTreeHead(r[0], bytes(r[1]), r[2], bytes(r[3])) for r in rows]

    def all(self, log_id: str) -> list[SignedTreeHead]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tree_size, root, timestamp_ms, signature FROM sths "
                "WHERE log_id = ? ORDER BY tree_size",
                (log_id,),
            ).fetchall()
        return [SignedTreeHead(r[0], bytes(r[1]), r[2], bytes(r[3])) for r in rows]

    def logs(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute("SELECT DISTINCT log_id FROM sths ORDER BY log_id").fetchall()
        return [r[0] for r in rows]

    def close(self) -> None:
        self._conn.close()
