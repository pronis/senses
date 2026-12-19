"""How fast the internet connection is, from a short download and upload once a day.

Off until the person switches it on: it uses data, and it asks a company's server for it.
"""

from __future__ import annotations

import http.client
import json
import os
import statistics
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from urllib.parse import urlsplit

from senses import settings
from senses.checks import Check, Context, Metric, Reading, Rule, output
from senses.checks.network import TIMES
from senses.checks.wire import (
    counted,
    default_route,
    only_ipv6,
    own_devices,
    place_of,
    usual_place,
)  # fmt: skip
from senses.history import DAY_S
from senses.state import state_path

SERVER = "https://speed.cloudflare.com"
DOWN_BYTES, UP_BYTES = 50_000_000, 25_000_000
#: Each way stops here, however little got through.
SECONDS = 8.0
#: The day's test is the first chance from this hour on, when few people use their line.
HOUR = 5
#: A slow result is measured once more after this long, and tells only if it is slow again.
AGAIN_S = 3600.0
#: Usual is the middle of the last two weeks' results, from this many on and once they reach
#: back a full day. Until there are that many, a day has up to MOST_TESTS tests.
LEAST_RESULTS = 5
#: A result is kept within this long of its test's start, and tests are an hour apart.
SAME_TEST_S = 1200.0
#: Slow is this many times the usual.
SLOW = 0.5
#: Tests a day, failed ones included: each can cost the whole download.
MOST_TESTS = 3
WAYS = (("down_mbps", "down_x"), ("up_mbps", "up_x"))
CHUNK = 1 << 16


class Speed(Check):
    id = "speed"
    title = "Internet speed"
    about = (
        f"A download and an upload of at most {DOWN_BYTES // 10**6} and {UP_BYTES // 10**6} MB "
        f"once a day, and up to {MOST_TESTS} times a day until {LEAST_RESULTS} results are in, "
        "from Cloudflare's speed test. Nothing is compared with the usual until the results kept "
        "reach back a full day. A slow result is measured once more an hour later."
    )
    interval_s = 600.0
    timeout_s = 60.0
    on_by_default = False
    learns = True
    metrics = {
        "down_mbps": Metric("Download", "Mbit/s"),
        "up_mbps": Metric("Upload", "Mbit/s"),
        "down_x": Metric("Download, the better of two tests", TIMES, keep=False),
        "up_x": Metric("Upload, the better of two tests", TIMES, keep=False),
    }
    rules = (
        Rule(
            "down_x", "Downloads are slower than usual",
            "{down_mbps:.0f} Mbit/s down, {down_x:.1f} times the usual, measured twice",
            warn=SLOW, below=True, remind_s=24 * 3600,
        ),
        Rule(
            "up_x", "Uploads are slower than usual",
            "{up_mbps:.0f} Mbit/s up, {up_x:.1f} times the usual, measured twice",
            warn=SLOW, below=True, remind_s=24 * 3600,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._server = os.environ.get("PRONIS_SENSES_SPEED_SERVER") or SERVER
        self._last: dict[str, float] | None = None
        self._at = 0.0
        self._place: str | None = None
        self._again = False  # a slow result is to be measured once more
        self._not_before = float("-inf")
        self._tests: tuple[float, int] | None = None  # the day, and how many started in it
        #: The network of each test run before the usual one was known, by when it began.
        self._where: dict[str, str] = {}

    def read(self, ctx: Context) -> Iterable[Reading]:
        if only_ipv6(ctx.root):
            raise RuntimeError("a connection with IPv6 only is not read yet")
        day = day_start(wall := time.time())
        if self._tests is None:
            self._tests = self._recall_tests(ctx, wall)
        route = default_route(ctx.root)
        self._place = place_of(ctx.root, route) if route else None
        if self._last is None:
            self._recall(ctx, day, wall)
        if self._tests[0] != day:
            self._tests = (day, 0)
        here = usual_place(ctx.root, route)
        due = (
            ctx.now >= self._not_before
            and self._tests[1] < MOST_TESTS
            and (
                self._at < day or (self._again and here)
                or len(self._results(ctx, "down_mbps")) < LEAST_RESULTS
            )
            # While the usual network is still being found out this may be a phone's hotspot.
            and (here or (here is None and metered(ctx.root) is False))
        )  # fmt: skip
        if due:
            # Whatever happens, not a test every ten minutes.
            self._not_before, self._tests = ctx.now + AGAIN_S, (day, self._tests[1] + 1)
            self._where = {
                at: where for at, where in self._where.items() if float(at) > wall - 15 * 86400
            }
            if here is None and self._place:
                self._where[str(wall)] = self._place
            kept = {"day": day, "tests": self._tests[1], "at": wall, "where": self._where}
            try:
                settings.save(state_path("speed.json"), kept)
            except OSError:
                pass  # a full disk: counted until the next restart
            if not (result := measure(ctx, self._server)):
                raise RuntimeError("too little got through to tell the speed")
            self._at = wall
            if here:
                self._judge(result, {metric: self._results(ctx, metric) for metric, _ in WAYS})
            else:
                self._last, self._again = dict(result), False  # shown, never told
        if self._last is None:
            if route is None:
                raise RuntimeError("not measured while offline")
            if here is False and self._place:  # None: the router has not answered yet
                raise RuntimeError("only measured on your usual network")
            if here is None and (paid := metered(ctx.root)) is not False:
                raise RuntimeError(
                    "not measured on a metered network" if paid
                    else "first test once your usual network is known"
                )  # fmt: skip
            raise RuntimeError("no result yet; tried again later")
        last = self._last
        # Nothing is compared before the usual network is known.
        if here is None and route is not None:
            last = {metric: last[metric] for metric, _ in WAYS if metric in last}
        return [Reading(last, fresh=due)]

    def _judge(
        self, result: dict[str, float], before: dict[str, list[tuple[float, float]]]
    ) -> None:
        """Puts a result beside the usual, together with the one before it: only two slow ones
        in a row, in the same direction, make a slow line."""
        self._last, self._again = dict(result), False
        for metric, times in WAYS:
            kept = before[metric]
            # Nothing is said about what is usual before a full day of results.
            if metric not in result or len(kept) < LEAST_RESULTS:
                continue
            if kept[-1][0] - kept[0][0] < DAY_S:
                continue
            usual = statistics.median(value for _, value in before[metric])
            better = max(result[metric], before[metric][-1][1])
            self._last[times] = better / usual
            self._again |= result[metric] / usual <= SLOW < better / usual

    def _recall_tests(self, ctx: Context, wall: float) -> tuple[float, int]:
        """How many tests were already started today, when the runner was restarted since."""
        try:
            said = json.loads(state_path("speed.json").read_text())
            day, tests, at = float(said["day"]), int(said["tests"]), float(said["at"])
            self._where = {str(float(at)): str(on) for at, on in said.get("where", {}).items()}
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return (0.0, 0)
        self._wait(ctx, at, wall)
        return (day, tests)

    def _wait(self, ctx: Context, at: float, wall: float) -> None:
        """No test within the hour after the one at `at`."""
        left = min(AGAIN_S, at + AGAIN_S - wall)
        self._not_before = max(self._not_before, ctx.now + left)

    def _recall(self, ctx: Context, day: float, wall: float) -> None:
        """Today's result, when the runner was restarted since."""
        past = {metric: self._results(ctx, metric) for metric, _ in WAYS}
        today = {name: found[-1] for name, found in past.items() if found and found[-1][0] >= day}
        if today:
            self._at = max(at for at, _ in today.values())
            self._judge(
                {name: value for name, (_, value) in today.items()},
                {name: found[:-1] for name, found in past.items()},
            )
            if self._again:
                self._wait(ctx, self._at, wall)

    def _results(self, ctx: Context, metric: str) -> list[tuple[float, float]]:
        """The kept results that say something about the network this computer is on now."""
        # Each as it was measured: averaged down, two tests an hour apart become one.
        return [
            (at, value) for at, value in ctx.past(metric, "", 14 * 24, 14 * 24 * 60)
            if all(
                on == self._place for began, on in self._where.items()
                if abs(at - float(began)) < SAME_TEST_S
            )
        ]  # fmt: skip


def metered(root: Path) -> bool | None:
    """Whether NetworkManager takes this connection for one paid by the megabyte, or None when
    it does not say. It calls a VPN not metered whatever that runs over, so a VPN is not asked.
    Android's hotspots say it themselves; an iPhone's is not recognised."""
    ask = ["env", "LC_ALL=C", "nmcli", "-g", "GENERAL.METERED", "device", "show"]
    said = [(output([*ask, device]) or "").split(" ")[0].strip() for device in own_devices(root)]
    if "yes" in said:
        return True
    return False if said and set(said) == {"no"} else None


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
        # shortcut: a copy to a disk in the same house counts too, and can hide a slow line.
        first = counted(ctx.root, route.device) if route else None

        def total(own: int) -> int:
            now = counted(ctx.root, route.device) if route and first else None
            return max(own, now[way] - first[way]) if now and first else own

        return total

    down = rate(download(server, on_the_line(0)))
    try:
        up = rate(upload(server, on_the_line(1)))
    except (OSError, http.client.HTTPException):
        up = None  # the download is measured all the same, and is not done again for it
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
        while (spent := time.monotonic() - began) < SECONDS and (some := answer.read1(CHUNK)):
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
