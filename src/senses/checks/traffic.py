"""How much this computer sends and receives, against what is usual at this hour."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Iterable
from typing import Any

from senses import settings
from senses.checks import Check, Context, Metric, Reading, Rule
from senses.checks.network import TIMES
from senses.checks.wire import counted, default_route, only_ipv6
from senses.state import state_path

#: A Mysterium node carries other people's traffic through network devices of its own, one per
#: visitor. The kernel counts what passes each as it happens.
VISITORS = "myst*"
#: Usual is never taken for less than this, or the first web page at a quiet hour is 100 times it.
LEAST_USUAL = 0.1
#: This month's totals in GB, kept across restarts: what the kernel counts starts again at zero.
MONTH = ("month_down_gb", "month_up_gb", "month_visitors_gb")
#: Today's, kept the same way. The history keeps each day's last value, for a bar a day.
DAY = ("day_down_gb", "day_up_gb", "day_visitors_gb")


class Traffic(Check):
    id = "traffic"
    title = "Network use"
    about = (
        "What this computer receives and sends. What a Mysterium node passes on for others is "
        "taken out and shown apart."
    )
    learns = True
    metrics = {
        "down_mbps": Metric("Receiving", "Mbit/s"),
        "up_mbps": Metric("Sending", "Mbit/s"),
        "visitors_mbps": Metric("Passed on by Mysterium", "Mbit/s"),
        "down_x": Metric("Receiving", TIMES, keep=False),
        "up_x": Metric("Sending", TIMES, keep=False),
        "down_usual_mbps": Metric("Receiving, usual at this hour", "Mbit/s", keep=False),
        "up_usual_mbps": Metric("Sending, usual at this hour", "Mbit/s", keep=False),
        "month_down_gb": Metric("Received this month", "GB", keep=False),
        "month_up_gb": Metric("Sent this month", "GB", keep=False),
        "month_visitors_gb": Metric("Passed on by Mysterium this month", "GB", keep=False),
        "day_down_gb": Metric("Received today", "GB", daily=True),
        "day_up_gb": Metric("Sent today", "GB", daily=True),
        "day_visitors_gb": Metric("Passed on by Mysterium today", "GB", daily=True),
        # What a data allowance counts: everything the line carried, both ways.
        "day_line_gb": Metric("Carried by the line today", "GB", daily=True),
    }
    rules = (
        Rule(
            "up_x", "This computer is sending far more than usual",
            "It has sent {up_mbps:.0f} Mbit/s for half an hour, {up_x:.0f} times what is usual at "
            "this time",
            warn=2, margin=0.5, hold_s=1800, also=("up_mbps", 3), alert="up", usual="up_usual_mbps",
        ),
        Rule(
            "down_x", "This computer is receiving far more than usual",
            "It has received {down_mbps:.0f} Mbit/s for half an hour, {down_x:.0f} times what is "
            "usual at this time",
            warn=2, margin=0.5, hold_s=1800, also=("down_mbps", 20), alert="down",
            usual="down_usual_mbps",
        ),
        Rule(
            "day_line_gb", "This connection carried more than your daily share",
            "It has carried {day_line_gb:.1f} GB today, received and sent",
            person_sets=True, alert="day", remind_s=86400,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._before: tuple[float, str, dict[str, tuple[int, int]]] | None = None
        self._totals: dict[str, Any] | None = None

    def read(self, ctx: Context) -> Iterable[Reading]:
        if only_ipv6(ctx.root):
            raise RuntimeError("a connection with IPv6 only is not read yet")
        route = default_route(ctx.root)
        if route is None:
            self._before = None
            totals = self._add((0, 0, 0))
            del totals["month_visitors_gb"], totals["day_visitors_gb"]
            totals["day_line_gb"] = round(totals["day_down_gb"] + totals["day_up_gb"], 3)
            return [Reading({"down_mbps": 0.0, "up_mbps": 0.0, **totals})]
        visitors = [path.name for path in (ctx.root / "sys/class/net").glob(VISITORS)]
        counts = {
            name: count for name in (route.device, *visitors) if (count := counted(ctx.root, name))
        }
        before, self._before = self._before, (ctx.now, route.device, counts)
        # The first reading has nothing to be compared with, and one after a change of cable
        # or a device that started again at zero would be nonsense.
        if before is None or before[1] != route.device or ctx.now <= before[0]:
            return [Reading({})]
        seconds, was = ctx.now - before[0], before[2]
        if route.device not in counts or route.device not in was:
            return [Reading({})]
        (came, went), (came_then, went_then) = counts[route.device], was[route.device]
        moved = (came - came_then, went - went_then)
        if min(moved) < 0:
            return [Reading({})]
        # What a visitor receives came in over the same line first, and what they send leaves
        # over it again: each byte is on the line once in each direction.
        passed = sum(
            max(0, sum(counts[name]) - sum(was.get(name, (0, 0)))) for name in visitors
            if name in counts
        )  # fmt: skip
        own = [max(0, bytes_ - passed) for bytes_ in moved]
        down, up = (bytes_ * 8e-6 / seconds for bytes_ in own)
        values = {"down_mbps": down, "up_mbps": up, **self._add((*own, passed))}
        values["day_line_gb"] = round(
            values["day_down_gb"] + values["day_up_gb"] + 2 * values["day_visitors_gb"], 3
        )
        if visitors:
            values["visitors_mbps"] = passed * 8e-6 / seconds
        else:
            del values["month_visitors_gb"], values["day_visitors_gb"]
        for metric, times in (("down_mbps", "down_x"), ("up_mbps", "up_x")):
            usual = ctx.usual(metric, "")
            if usual is not None:
                values[times] = values[metric] / max(usual, LEAST_USUAL)
                values[metric.replace("_mbps", "_usual_mbps")] = max(usual, LEAST_USUAL)
        return [Reading(values)]

    def _add(self, moved: tuple[int, int, int]) -> dict[str, float]:
        """Adds bytes (received, sent, passed on) to this month's and today's totals and gives
        them in GB."""
        now = time.localtime(time.time())
        if self._totals is None:
            try:
                self._totals = json.loads(state_path("traffic.json").read_text())
                for metric in (*MONTH, *DAY):
                    self._totals[metric] = float(self._totals.get(metric, 0.0))
                    if not math.isfinite(self._totals[metric]):
                        raise ValueError(metric)  # NaN would break the panel's JSON
            except (OSError, ValueError, TypeError, AttributeError):
                self._totals = {}  # none yet, or unreadable: counted from now
        for period, metrics, form in (("month", MONTH, "%Y-%m"), ("day", DAY, "%Y-%m-%d")):
            if self._totals.get(period) != (this := time.strftime(form, now)):
                self._totals.update({period: this, **dict.fromkeys(metrics, 0.0)})
            for metric, bytes_ in zip(metrics, moved, strict=True):
                self._totals[metric] += bytes_ / 1e9
        if any(moved):
            try:
                settings.save(state_path("traffic.json"), self._totals)
            except OSError:
                pass  # a full disk: counted until the next restart
        return {m: round(self._totals[m], 3) for m in (*MONTH, *DAY)}
