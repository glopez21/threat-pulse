"""Disk-backed persistent queue using SQLite for reliable log shipping."""

import json
import logging
import sqlite3
import threading
import time
from collections.abc import Generator
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL,
    retries INTEGER DEFAULT 0,
    last_error TEXT,
    locked_at REAL,
    locked_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_entries_created ON entries(created_at);
CREATE INDEX IF NOT EXISTS idx_entries_locked ON entries(locked_at);
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
"""


class DiskQueue:
    """Persistent, thread-safe queue backed by SQLite.

    Entries are serialized as JSON and stored with retry tracking.
    Supports claiming entries for delivery (to avoid double-send on crash).
    """

    def __init__(self, path: str | Path, max_retries: int = 5):
        self._path = Path(path)
        self._max_retries = max_retries
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._closed = False
        self._init_db()

    def _init_db(self):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path), timeout=30)
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        self._release_stale_locks()

    def _release_stale_locks(self):
        stale = (time.time() - 300,)
        self._conn.execute("UPDATE entries SET locked_at = NULL, locked_by = NULL WHERE locked_at < ?", stale)
        self._conn.commit()

    def _get_conn(self) -> sqlite3.Connection:
        if self._closed or self._conn is None:
            raise RuntimeError("Queue is closed")
        return self._conn

    def put(self, payload: dict[str, Any]) -> int:
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                "INSERT INTO entries (payload, created_at) VALUES (?, ?)",
                (json.dumps(payload, default=str), time.time()),
            )
            conn.commit()
            return conn.lastrowid or 0

    def put_batch(self, payloads: list[dict[str, Any]]) -> int:
        with self._lock:
            conn = self._get_conn()
            now = time.time()
            rows = [(json.dumps(p, default=str), now) for p in payloads]
            conn.executemany("INSERT INTO entries (payload, created_at) VALUES (?, ?)", rows)
            conn.commit()
            return len(rows)

    def claim(self, batch_size: int = 100, lock_seconds: int = 60) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._get_conn()
            now = time.time()
            cutoff = now - lock_seconds
            conn.execute(
                """UPDATE entries SET locked_at = ?, locked_by = ?
                   WHERE locked_at IS NULL AND retries < ?
                   AND (locked_at IS NULL OR locked_at < ?)""",
                (now, f"claim-{now}", self._max_retries, cutoff),
            )
            conn.commit()
            rows = conn.execute(
                "SELECT id, payload FROM entries WHERE locked_at = ? ORDER BY id LIMIT ?",
                (now, batch_size),
            ).fetchall()
            return [{"id": r[0], "payload": json.loads(r[1])} for r in rows]

    def ack(self, entry_id: int):
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
            conn.commit()

    def ack_batch(self, entry_ids: list[int]):
        with self._lock:
            conn = self._get_conn()
            for eid in entry_ids:
                conn.execute("DELETE FROM entries WHERE id = ?", (eid,))
            conn.commit()

    def fail(self, entry_id: int, error: str = ""):
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                "UPDATE entries SET retries = retries + 1, last_error = ?, locked_at = NULL, locked_by = NULL WHERE id = ?",
                (error[:500], entry_id),
            )
            conn.commit()

    def fail_batch(self, failures: list[tuple[int, str]]):
        with self._lock:
            conn = self._get_conn()
            for eid, err in failures:
                conn.execute(
                    "UPDATE entries SET retries = retries + 1, last_error = ?, locked_at = NULL, locked_by = NULL WHERE id = ?",
                    (err[:500], eid),
                )
            conn.commit()

    def depth(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) FROM entries WHERE retries < ?", (self._max_retries,)).fetchone()
            return row[0] if row else 0

    def dead_letters(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) FROM entries WHERE retries >= ?", (self._max_retries,)).fetchone()
            return row[0] if row else 0

    def close(self):
        with self._lock:
            self._closed = True
            self._release_stale_locks()
            if self._conn:
                self._conn.close()
                self._conn = None

    def __len__(self) -> int:
        return self.depth()

    def __iter__(self) -> Generator[dict[str, Any], None, None]:
        while True:
            batch = self.claim(batch_size=100)
            if not batch:
                break
            for item in batch:
                yield item
                self.ack(item["id"])
