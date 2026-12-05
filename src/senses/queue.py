"""The durable local queue behind the door (Spec 2 rule 2).

At-least-once: `lease` hands rows out under a deadline and `ack` removes them,
so a consumer that dies before acking sees the same event again. Nothing is
dropped by a restart — every append is committed to SQLite before the door
answers.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from pronis_senses.event import SenseEvent

DEDUP_WINDOW_S = 60.0
DEFAULT_LEASE_S = 30.0

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source       TEXT    NOT NULL,
    kind         TEXT    NOT NULL,
    payload      TEXT    NOT NULL,
    payload_hash TEXT    NOT NULL,
    urgency      REAL    NOT NULL,
    sender       TEXT,
    taint        TEXT    NOT NULL,
    received_at  REAL    NOT NULL,
    leased_until REAL    NOT NULL DEFAULT 0,
    acked        INTEGER NOT NULL DEFAULT 0,
    attempts     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS events_dedup ON events (source, kind, payload_hash, received_at);
CREATE INDEX IF NOT EXISTS events_pending ON events (acked, leased_until, id);
"""


@dataclass(frozen=True)
class QueuedEvent:
    id: int
    event: SenseEvent
    received_at: float


class SenseQueue:
    """A SQLite-backed queue. Safe to share across threads; one connection, one lock."""

    def __init__(self, path: str | Path, dedup_window_s: float = DEDUP_WINDOW_S) -> None:
        self.path = Path(path).expanduser()
        self.dedup_window_s = dedup_window_s
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(_SCHEMA)
        try:  # a queue db from before the attempts column existed
            self._db.execute("ALTER TABLE events ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        self._lock = threading.Lock()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def append(self, event: SenseEvent, now: float | None = None) -> tuple[int, bool]:
        """Store one event. Returns `(id, deduped)`; a duplicate keeps the first row's id."""
        now = time.time() if now is None else now
        digest = event.payload_hash
        with self._lock, self._db:
            row = self._db.execute(
                "SELECT id FROM events WHERE source=? AND kind=? AND payload_hash=?"
                " AND received_at > ? ORDER BY id DESC LIMIT 1",
                (event.source, event.kind, digest, now - self.dedup_window_s),
            ).fetchone()
            if row is not None:
                return int(row["id"]), True
            cur = self._db.execute(
                "INSERT INTO events (source, kind, payload, payload_hash, urgency, sender,"
                " taint, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.source,
                    event.kind,
                    json.dumps(event.payload, default=str),
                    digest,
                    event.urgency,
                    event.sender,
                    event.taint,
                    now,
                ),
            )
            return int(cur.lastrowid), False

    def lease(
        self, limit: int = 32, lease_s: float = DEFAULT_LEASE_S, now: float | None = None
    ) -> list[QueuedEvent]:
        """Hand out up to `limit` unacked events whose previous lease has expired."""
        now = time.time() if now is None else now
        with self._lock, self._db:
            rows = self._db.execute(
                "SELECT * FROM events WHERE acked=0 AND leased_until<=? ORDER BY id LIMIT ?",
                (now, limit),
            ).fetchall()
            if rows:
                self._db.executemany(
                    "UPDATE events SET leased_until=? WHERE id=?",
                    [(now + lease_s, row["id"]) for row in rows],
                )
        return [_queued(row) for row in rows]

    def ack(self, ids: list[int] | tuple[int, ...]) -> None:
        if not ids:
            return
        with self._lock, self._db:
            self._db.executemany("UPDATE events SET acked=1 WHERE id=?", [(i,) for i in ids])

    def fail(self, ids: list[int]) -> dict[int, int]:
        """Record a failed delivery: bump `attempts`, free the lease for retry.

        Returns each id's new attempt count, so a caller can decide whether
        the row has failed enough times to give up on.
        """
        if not ids:
            return {}
        placeholders = ",".join("?" * len(ids))
        with self._lock, self._db:
            self._db.execute(
                f"UPDATE events SET attempts = attempts + 1, leased_until = 0"
                f" WHERE id IN ({placeholders})",
                ids,
            )
            rows = self._db.execute(
                f"SELECT id, attempts FROM events WHERE id IN ({placeholders})", ids
            ).fetchall()
        return {int(row["id"]): int(row["attempts"]) for row in rows}

    def pending(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT COUNT(*) AS n FROM events WHERE acked=0").fetchone()
        return int(row["n"])

    def purge_acked(self, now: float | None = None) -> int:
        """Drop acked rows past the dedup window — they can no longer suppress anything."""
        now = time.time() if now is None else now
        with self._lock, self._db:
            cur = self._db.execute(
                "DELETE FROM events WHERE acked=1 AND received_at <= ?",
                (now - self.dedup_window_s,),
            )
        return cur.rowcount


def _queued(row: sqlite3.Row) -> QueuedEvent:
    return QueuedEvent(
        id=int(row["id"]),
        event=SenseEvent(
            source=row["source"],
            kind=row["kind"],
            payload=json.loads(row["payload"]),
            urgency=float(row["urgency"]),
            sender=row["sender"],
            taint=row["taint"],
        ),
        received_at=float(row["received_at"]),
    )
