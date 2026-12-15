"""How fast the internet connection is, from a short download and upload once a day.

Off until the person switches it on: it uses data, and it asks a company's server for it.
"""

from __future__ import annotations

import http.client
import os
import statistics
import time
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from senses.checks import Check, Context, Metric, Reading, Rule
from senses.checks.network import TIMES
from senses.checks.wire import counted, default_route

SERVER = "https://speed.cloudflare.com"
DOWN_BYTES, UP_BYTES = 50_000_000, 25_000_000
#: Each way stops here, however little got through.
SECONDS = 8.0
#: The day's test is the first chance from this hour on, when few people use their line.
HOUR = 5
#: A slow result is measured once more after this long, and tells only if it is slow again.
AGAIN_S = 3600.0
#: Usual is the middle of the last two weeks' results, from this many on.
LEAST_RESULTS = 5
CHUNK = 1 << 16


class Speed(Check):
    id = "speed"
    title = "Internet speed"
    about = (
        f"A download and an upload of at most {DOWN_BYTES // 10**6} and {UP_BYTES // 10**6} MB "
        "once a day, from Cloudflare's speed test. A slow result is measured once more an hour "
        "later."
    )
    interval_s = 600.0
    timeout_s = 60.0
    on_by_default = False
    learns = True
    metrics = {
        "down_mbps": Metric("Download", "Mbit/s"),
        "up_mbps": Metric("Upload", "Mbit/s"),
        "down_x": Metric("Download", TIMES, keep=False),
        "up_x": Metric("Upload", TIMES, keep=False),
    }
    rules = (
        Rule(
            "down_x", "Downloads are slower than usual",
            "{down_mbps:.0f} Mbit/s down, {down_x:.1f} times the usual, measured twice",
            warn=0.5, below=True, hold_s=AGAIN_S + 300, remind_s=24 * 3600,
        ),
        Rule(
            "up_x", "Uploads are slower than usual",
            "{up_mbps:.0f} Mbit/s up, {up_x:.1f} times the usual, measured twice",
            warn=0.5, below=True, hold_s=AGAIN_S + 300, remind_s=24 * 3600,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._server = os.environ.get("PRONIS_SENSES_SPEED_SERVER") or SERVER
        self._last: dict[str, float] | None = None
        self._at = 0.0
        self._again: float | None = None  # when a slow result is measured once more
        self._not_before = float("-inf")

    def read(self, ctx: Context) -> Iterable[Reading]:
        wall = time.time()
        day = day_start(wall)
        if self._last is None:
            self._recall(ctx, wall, day)
        again = self._again is not None and ctx.now >= self._again
        due = (self._at < day or again) and ctx.now >= self._not_before
        if due:
            # Whatever happens, not a test every ten minutes.
            self._not_before, self._again = ctx.now + AGAIN_S, None
            if not (result := measure(ctx, self._server)):
                raise RuntimeError("too little got through to tell the speed")
            self._last, self._at = result, wall
        if self._last is None:
            raise RuntimeError("the last test did not get through; it is tried again in an hour")
        values = dict(self._last)
        for metric, times in (("down_mbps", "down_x"), ("up_mbps", "up_x")):
            results = [value for _, value in ctx.past(metric, "", 14 * 24)]
            if metric in values and len(results) >= LEAST_RESULTS:
                values[times] = values[metric] / statistics.median(results)
        if due and not again and min(values.get("down_x", 1), values.get("up_x", 1)) <= 0.5:
            self._again = ctx.now + AGAIN_S
        return [Reading(values, fresh=due)]

    def _recall(self, ctx: Context, wall: float, day: float) -> None:
        """Today's result, when the runner was restarted since."""
        found = {
            metric: past[-1][1] for metric in ("down_mbps", "up_mbps")
            if (past := ctx.past(metric, "", (wall - day) / 3600))
        }  # fmt: skip
        if found:
            self._last, self._at = found, wall


def day_start(wall: float) -> float:
    local = time.localtime(wall)
    today = time.mktime((*local[:3], HOUR, 0, 0, 0, 0, -1))
    if today <= wall:
        return today
    return time.mktime((local[0], local[1], local[2] - 1, HOUR, 0, 0, 0, 0, -1))


def measure(ctx: Context, server: str) -> dict[str, float]:
    route = default_route(ctx.root)

    def on_the_line(way: int) -> Callable[[int], int]:
        """Everything the line carries counts, not this test's share of it: a busy line is
        not a slow one."""
        first = counted(ctx.root, route.device) if route else None

        def total(own: int) -> int:
            now = counted(ctx.root, route.device) if route and first else None
            return max(own, now[way] - first[way]) if now and first else own

        return total

    down = rate(download(server, on_the_line(0)))
    up = rate(upload(server, on_the_line(1)))
    return {name: value for name, value in (("down_mbps", down), ("up_mbps", up)) if value}


def rate(marks: list[tuple[float, int]]) -> float | None:
    """Mbit/s once it is up to speed: the first quarter of what came is left out."""
    if len(marks) < 4:
        return None
    begin = next(mark for mark in marks if mark[1] >= marks[-1][1] / 4)
    seconds, moved = marks[-1][0] - begin[0], marks[-1][1] - begin[1]
    return moved * 8e-6 / seconds if seconds > 0 and moved > 0 else None


def connect(server: str) -> http.client.HTTPConnection:
    parts = urlsplit(server)
    kind = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    return kind(parts.netloc, timeout=SECONDS)


HEADERS = {"user-agent": "desktop-senses"}


def download(server: str, total: Callable[[int], int]) -> list[tuple[float, int]]:
    link = connect(server)
    try:
        link.request("GET", f"/__down?bytes={DOWN_BYTES}", headers=HEADERS)
        answer = link.getresponse()
        if answer.status != 200:
            raise RuntimeError(f"the speed test's server refused ({answer.status})")
        began, own, marks = time.monotonic(), 0, []
        while (spent := time.monotonic() - began) < SECONDS and (some := answer.read(CHUNK)):
            own += len(some)
            marks.append((spent, total(own)))
        return marks
    finally:
        link.close()


def upload(server: str, total: Callable[[int], int]) -> list[tuple[float, int]]:
    link = connect(server)
    try:
        link.putrequest("POST", "/__up")
        for name, value in {**HEADERS, "content-length": str(UP_BYTES)}.items():
            link.putheader(name, value)
        link.endheaders()
        began, own, marks, some = time.monotonic(), 0, [], bytes(CHUNK)
        while (spent := time.monotonic() - began) < SECONDS and own < UP_BYTES:
            some = some[: UP_BYTES - own]
            link.send(some)
            own += len(some)
            marks.append((spent, total(own)))
        return marks
    finally:
        link.close()
