"""What each number was, on this computer only: a row a minute for two weeks, an hourly summary
for a year, and the normal range drawn from them.

The runner is the only writer of everything but `acts`, which is the person's own word on an
alert and is written only by the door. Two processes open this file, so it is in WAL mode.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import statistics
import time
from pathlib import Path
from typing import Any

MINUTE_DAYS, HOUR_DAYS = 14, 365
#: Normal is drawn from the last eight weeks, and not before a full day is in.
NORMAL_WEEKS, LEARNING_DAYS = 8, 1
#: Fewest hours recorded, on two days or more, that tell what is usual for a check that
#: records rarely; otherwise a day's worth (24).
LEAST_ROWS = 5
#: The spread is never narrower than this share of the middle value, or a number that hardly
#: ever moves would call its first small move abnormal.
LEAST_SPREAD = 0.1
DAY_S = 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS minutes (
    metric TEXT NOT NULL, at INTEGER NOT NULL, mean REAL NOT NULL, high REAL NOT NULL,
    PRIMARY KEY (metric, at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hours (
    metric TEXT NOT NULL, at INTEGER NOT NULL, mean REAL NOT NULL, high REAL NOT NULL,
    PRIMARY KEY (metric, at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS checks (id TEXT PRIMARY KEY, at REAL NOT NULL, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, key TEXT NOT NULL, opened_at REAL NOT NULL, resolved_at REAL,
    doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_by_key ON alerts (key, id);
CREATE UNIQUE INDEX IF NOT EXISTS alerts_open ON alerts (key) WHERE resolved_at IS NULL;
CREATE TABLE IF NOT EXISTS acts (
    key TEXT PRIMARY KEY, at REAL NOT NULL, level INTEGER NOT NULL, until REAL
);
"""


def metric_name(check: str, metric: str, subject: str = "") -> str:
    return f"{check}.{metric}:{subject}" if subject else f"{check}.{metric}"


class History:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        # Checks of this computer's own are in here as they were written, a token in an address
        # included. Before WAL: its files take this one's permissions.
        for end in ("", "-wal", "-shm"):  # the last two may be left from before this did it
            with contextlib.suppress(FileNotFoundError):  # one kept in memory has no file
                Path(f"{self.path}{end}").chmod(0o600)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        self._db.close()

    # -- numbers ---------------------------------------------------------------------------

    def add_minute(self, at: float, values: dict[str, tuple[float, float]]) -> None:
        """One minute's mean and highest value per metric; the first minute of an hour also
        sums up the hour before and drops what is past its keep."""
        minute = int(at) // 60 * 60
        with self._db:
            first = self._db.execute(
                "SELECT 1 FROM minutes WHERE at >= ? LIMIT 1", (minute // 3600 * 3600,)
            ).fetchone() is None
            self._db.executemany(
                "INSERT OR REPLACE INTO minutes VALUES (?, ?, ?, ?)",
                [(name, minute, mean, high) for name, (mean, high) in values.items()],
            )
            if first:
                self._sum_up(minute)

    def _sum_up(self, now: int) -> None:
        # Every finished hour still in minutes and not summed yet, so hours the computer was
        # off or the runner was down between two starts are not lost.
        self._db.execute(
            """INSERT OR IGNORE INTO hours
               SELECT metric, at / 3600 * 3600, avg(mean), max(high) FROM minutes
               WHERE at < ? GROUP BY metric, at / 3600""",
            (now // 3600 * 3600,),
        )
        self._db.execute("DELETE FROM minutes WHERE at < ?", (now - MINUTE_DAYS * DAY_S,))
        self._db.execute("DELETE FROM hours WHERE at < ?", (now - HOUR_DAYS * DAY_S,))
        self._db.execute(
            "DELETE FROM alerts WHERE resolved_at < ?", (now - HOUR_DAYS * DAY_S,)
        )

    def series(self, metric: str, since: float, points: int = 96) -> list[tuple[int, float]]:
        """The metric since then, averaged down to about `points` values."""
        step = max(60, int(time.time() - since) // points)
        rows = self._db.execute(
            """SELECT at / ? * ? AS slot, avg(mean) AS mean FROM minutes
               WHERE metric = ? AND at >= ? GROUP BY slot ORDER BY slot""",
            (step, step, metric, since),
        )
        return [(row["slot"], row["mean"]) for row in rows]

    def days(self, metric: str, since: float) -> list[tuple[float, float]]:
        """The highest value of each day since then, by the start of the day here: what a total
        that starts again each day came to. The hour still in minutes is included."""
        rows = self._db.execute(
            """SELECT at, high, 1 AS summed FROM hours WHERE metric = ? AND at >= ?
               UNION ALL SELECT at, high, 0 FROM minutes WHERE metric = ? AND at >= max(?,
                 (SELECT coalesce(max(at) + 3600, 0) FROM hours WHERE metric = ?))
               ORDER BY at""",
            (metric, since, metric, since, metric),
        )
        days: dict[float, float] = {}
        for row in rows:
            at, day, before = row["at"], _day(row["at"]), _day(row["at"] - 60)
            if row["summed"]:
                # An hour that touches a midnight holds the last reading of the day before,
                # taken just after it, beside the new day's own traffic: it counts for neither.
                # shortcut: a day whose computer went off within its first hour gets no bar.
                if before == _day(at + 3599):
                    days[day] = max(days.get(day, row["high"]), row["high"])
            elif before != day:
                # The first minute can hold the last reading of the day before: it is that day's.
                if before in days:
                    days[before] = max(days[before], row["high"])
            else:
                days[day] = max(days.get(day, row["high"]), row["high"])
        return sorted(days.items())

    def normal(self, metric: str, now: float) -> dict[str, Any]:
        """The usual value for this hour, worked out again from the last weeks at every call: of
        this kind of day (a weekday or the weekend) once three are in, of any day until then.
        Until a full day has passed after the first whole hour recorded and a day's worth of
        hours (24) is recorded, or five on two days or more, or for an hour not yet seen on any
        day, how many days are in while it is still learning."""
        rows = self._db.execute(
            "SELECT at, mean FROM hours WHERE metric = ? AND at >= ? ORDER BY at",
            (metric, now - NORMAL_WEEKS * 7 * DAY_S),
        ).fetchall()
        days = len({time.localtime(row["at"])[:3] for row in rows})
        here = _slot(now)
        alike = [row["mean"] for row in rows if _slot(row["at"]) == here]
        if len(alike) < 3:
            # Too few days of this kind yet: this hour on any day, refined as days come in.
            alike = [row["mean"] for row in rows if _slot(row["at"])[1] == here[1]]
        # The first hour may be partial: a full day is counted from the first whole one.
        # A box off for days after its first hour has a day's time behind it, not a day's data:
        # a day's worth of hours must also be recorded, or a few on two days for a check that
        # records rarely (the speed test, once a day).
        enough = len(rows) >= 24 or (len(rows) >= LEAST_ROWS and days >= 2)
        early = not enough or rows[0]["at"] + 3600 + DAY_S > now
        if early or days < LEARNING_DAYS or not alike:
            return {"learning": True, "days": days}
        middle = statistics.median(alike)
        # 1.4826 turns the median distance into what a standard deviation would be.
        spread = 1.4826 * statistics.median(abs(value - middle) for value in alike)
        spread = max(spread, LEAST_SPREAD * abs(middle))
        return {"learning": False, "days": days, "median": middle, "spread": spread}

    # -- the runner's latest word on each check ----------------------------------------------

    def save_checks(self, at: float, docs: dict[str, dict[str, Any]]) -> None:
        with self._db:
            self._db.executemany(
                "INSERT OR REPLACE INTO checks VALUES (?, ?, ?)",
                [(name, at, json.dumps(doc)) for name, doc in docs.items()],
            )
            marks = ",".join("?" * len(docs))
            self._db.execute(f"DELETE FROM checks WHERE id NOT IN ({marks})", list(docs))

    def checks(self) -> tuple[float | None, list[dict[str, Any]]]:
        """When the runner last wrote, and what it said of each check."""
        rows = self._db.execute("SELECT at, doc FROM checks ORDER BY rowid").fetchall()
        docs = sorted((json.loads(row["doc"]) for row in rows), key=lambda doc: doc["order"])
        return (max((row["at"] for row in rows), default=None), docs)

    # -- alerts ------------------------------------------------------------------------------

    def save_alert(self, alert: dict[str, Any]) -> None:
        """Writes an alert, giving a new one its `id`."""
        doc = json.dumps({k: v for k, v in alert.items() if k != "id"})
        with self._db:
            if alert.get("id") is None:
                cursor = self._db.execute(
                    "INSERT INTO alerts (key, opened_at, resolved_at, doc) VALUES (?, ?, ?, ?)",
                    (alert["key"], alert["opened_at"], alert["resolved_at"], doc),
                )
                alert["id"] = cursor.lastrowid
            else:
                self._db.execute(
                    "UPDATE alerts SET resolved_at = ?, doc = ? WHERE id = ?",
                    (alert["resolved_at"], doc, alert["id"]),
                )

    def alerts(self, *, open_only: bool = False, limit: int = 50) -> list[dict[str, Any]]:
        """Open alerts first, then the latest resolved ones."""
        where = "WHERE resolved_at IS NULL" if open_only else ""
        rows = self._db.execute(
            f"SELECT id, doc FROM alerts {where} "
            "ORDER BY resolved_at IS NOT NULL, coalesce(resolved_at, opened_at) DESC LIMIT ?",
            (limit,),
        )
        return [{**json.loads(row["doc"]), "id": row["id"]} for row in rows]

    def last_notices(self) -> dict[str, tuple[float, int, float | None]]:
        """When each alert last notified, at which level, and when it was over, if it is."""
        rows = self._db.execute(
            "SELECT doc FROM alerts WHERE id IN (SELECT max(id) FROM alerts GROUP BY key)"
        )
        docs = [json.loads(row["doc"]) for row in rows]
        return {
            doc["key"]: (doc["notified_at"], doc["notified_level"], doc["resolved_at"])
            for doc in docs if doc["notified_at"] is not None
        }  # fmt: skip

    # -- what the person said of an alert ----------------------------------------------------

    def act(self, key: str, level: int, until: float | None = None) -> None:
        """No notice about this alert up to `level`: until then, or for good (it is expected).
        Level 0 takes back what was said."""
        with self._db:
            if level == 0:
                self._db.execute("DELETE FROM acts WHERE key = ?", (key,))
            else:
                self._db.execute(
                    "INSERT OR REPLACE INTO acts VALUES (?, ?, ?, ?)",
                    (key, time.time(), level, until),
                )

    def acts(self) -> dict[str, dict[str, Any]]:
        return {row["key"]: dict(row) for row in self._db.execute("SELECT * FROM acts")}


def _slot(at: float) -> tuple[bool, int]:
    local = time.localtime(at)
    return local.tm_wday >= 5, local.tm_hour


def _day(at: float) -> float:
    """The start of the day here that this moment falls in."""
    return time.mktime(time.localtime(at)[:3] + (0, 0, 0, 0, 0, -1))
