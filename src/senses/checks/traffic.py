"""How much this computer sends and receives, against what is usual at this hour."""

from __future__ import annotations

import json
import math
import os
import time
import urllib.error
import urllib.request
from collections import Counter, deque
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from senses import settings
from senses.checks import Check, Context, Metric, Reading, Rule
from senses.checks.network import TIMES
from senses.checks.senders import Senders
from senses.checks.wire import counted, default_route, only_ipv6
from senses.state import state_path

#: A Mysterium node carries other people's traffic through network devices of its own, one per
#: visitor. The kernel counts what passes each as it happens.
VISITORS = "myst*"
#: Usual is never taken for less than this, or the first web page at a quiet hour is 100 times it.
LEAST_USUAL = 0.1
#: Sending far more than usual is told after this long at its line (about 170 MB), and sooner the
#: faster it goes: a copy of everything leaves at full speed. The sender is sought as far back.
LASTS_MIN = 15
#: Sending under this many Mbit/s is never told: twice very little is still very little.
LEAST_BUSY = 1.5
#: Nor below what this computer passes only one minute in a hundred, so that one that often
#: sends a lot is not told about it every day. Off the minutes kept (two weeks), once a day's
#: worth is in, and worked out again every hour. shortcut: a copy that goes on for over three
#: hours raises it, as what is usual does; upgrade if the history marks the minutes of an alert.
BUSY_SHARE, BUSY_HOURS, BUSY_LEAST_MINUTES, BUSY_EVERY_S = 0.99, 14 * 24, 24 * 60, 3600
#: The programs that send the most, shown from this rate up.
SHOWN, WORTH_SHOWING_MBPS = 3, 0.1
#: This month's totals in GB, kept across restarts: what the kernel counts starts again at zero.
MONTH = ("month_down_gb", "month_up_gb", "month_visitors_gb", "month_boxes_gb")
#: Today's, kept the same way. The history keeps each day's last value, for a bar a day.
DAY = ("day_down_gb", "day_up_gb", "day_visitors_gb", "day_boxes_gb")
#: A model box plugged in here (a Tiiny) downloads over its own Wi-Fi, which this computer
#: cannot count. Context lists what each box has installed, finished downloads only, with sizes.
BOXES_URL = "http://127.0.0.1:18701/v1/models?shared=installed"
#: How often the boxes are asked: a download takes many minutes, and each ask reads the box.
BOXES_EVERY_S = 600
#: Listings a model may be missing from before it is taken as deleted: an hour.
FORGET_AFTER = 6


def installed_on_boxes() -> dict[str, dict[str, int]] | None:
    """Each model box that answers, with each installed model's size in bytes; None when
    context cannot be asked. A box that is unplugged or not ready is left out."""
    tokens = Path(os.environ.get("PRONIS_TOKEN_DIR", "~/.config/pronis/tokens")).expanduser()
    try:
        token = (tokens / "senses").read_text().strip()
        asked = urllib.request.Request(BOXES_URL, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(asked, timeout=5) as answer:  # noqa: S310 - a fixed loopback URL
            rows = json.load(answer).get("data")
    except (OSError, ValueError, AttributeError):
        return None
    boxes: dict[str, dict[str, int]] = {}
    for row in rows if isinstance(rows, list) else ():
        box = row.get("pronis_box") if isinstance(row, dict) else None
        owner = row.get("owned_by") if isinstance(row, dict) else None
        if not isinstance(box, dict) or not box.get("available") or not isinstance(owner, str):
            continue
        size = box.get("size_bytes")
        boxes.setdefault(row["owned_by"], {})[str(row.get("id"))] = size if type(size) is int else 0
    return boxes


def _line(totals: dict[str, float]) -> float:
    """What the line carried today, as a data allowance counts it: what a Mysterium visitor
    moves is on it once each way, and a model box's downloads came over the same internet."""
    return round(
        totals["day_down_gb"] + totals["day_up_gb"] + 2 * totals["day_visitors_gb"]
        + totals["day_boxes_gb"], 3
    )  # fmt: skip


class Traffic(Check):
    id = "traffic"
    title = "Network use"
    about = (
        "What this computer receives and sends. What a Mysterium node passes on for others is "
        "taken out and shown apart. What a model box plugged in here downloads is not measured: "
        "each finished download is counted by its size. The faster this computer sends, the sooner "
        "it alerts."
    )
    learns = True
    metrics = {
        "down_mbps": Metric("Receiving", "Mbit/s"),
        "up_mbps": Metric("Sending", "Mbit/s"),
        "visitors_mbps": Metric("Passed on by Mysterium", "Mbit/s"),
        "down_x": Metric("Receiving", TIMES, keep=False),
        "up_x": Metric("Sending", TIMES, keep=False),
        "up_busy_mbps": Metric("Sending, passed one minute in 100", "Mbit/s", keep=False),
        "down_usual_mbps": Metric("Receiving, usual at this hour", "Mbit/s", keep=False),
        "up_usual_mbps": Metric("Sending, usual at this hour", "Mbit/s", keep=False),
        "month_down_gb": Metric("Received this month", "GB", keep=False),
        "month_up_gb": Metric("Sent this month", "GB", keep=False),
        "month_visitors_gb": Metric("Passed on by Mysterium this month", "GB", keep=False),
        "day_down_gb": Metric("Received today", "GB", daily=True),
        "day_up_gb": Metric("Sent today", "GB", daily=True),
        "day_visitors_gb": Metric("Passed on by Mysterium today", "GB", daily=True),
        "month_boxes_gb": Metric(
            "Downloaded by a model box this month, finished downloads by size", "GB", keep=False
        ),
        "day_boxes_gb": Metric(
            "Downloaded by a model box today, finished downloads by size", "GB", daily=True
        ),
        "program_up_mbps": Metric("Sending, by", "Mbit/s", keep=False),
        # What a data allowance counts: everything the line carried, both ways.
        "day_line_gb": Metric("Carried by the line today", "GB", daily=True),
    }
    rules = (
        Rule(
            "up_x", "This computer is sending far more than usual",
            "It sends {up_mbps:.1f} Mbit/s, {up_x:.0f} times what is usual at this time{most}",
            warn=2, margin=0.5, hold_s=LASTS_MIN * 60, also=("up_mbps", "up_busy_mbps"), alert="up",
            usual="up_usual_mbps", usual_of="up_mbps", sooner=True,
        ),
        Rule(
            "down_x", "This computer is receiving far more than usual",
            "It has received {down_mbps:.0f} Mbit/s for half an hour, {down_x:.0f} times what is "
            "usual at this time",
            warn=2, margin=0.5, hold_s=1800, also=("down_mbps", 20), alert="down",
            usual="down_usual_mbps", usual_of="down_mbps",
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
        self._senders = Senders()
        self._sent: deque[tuple[int, Counter[str]]] = deque(maxlen=LASTS_MIN)
        self._busy: tuple[float, float] | None = None  # when it was worked out, and what it is
        self._boxes_at: float | None = None
        self._changed = False  # the boxes' list changed, to be saved with the totals

    def read(self, ctx: Context) -> Iterable[Reading]:
        if only_ipv6(ctx.root):
            raise RuntimeError("a connection with IPv6 only is not read yet")
        route = default_route(ctx.root)
        if route is None:
            self._before = None
            totals = self._add((0, 0, 0, self._downloaded(ctx.now)))
            totals["day_line_gb"] = _line(totals)
            del totals["month_visitors_gb"], totals["day_visitors_gb"]
            self._boxes_shown(totals)
            return [Reading({"down_mbps": 0.0, "up_mbps": 0.0, **totals})]
        visitors = [path.name for path in (ctx.root / "sys/class/net").glob(VISITORS)]
        counts = {
            name: count for name in (route.device, *visitors) if (count := counted(ctx.root, name))
        }
        before, self._before = self._before, (ctx.now, route.device, counts)
        programs = self._senders(ctx.root, route)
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
        values = {
            "down_mbps": down, "up_mbps": up, "up_busy_mbps": self._busy_up(ctx),
            **self._add((*own, passed, self._downloaded(ctx.now))),
        }  # fmt: skip
        values["day_line_gb"] = _line(values)
        self._boxes_shown(values)
        if visitors:
            values["visitors_mbps"] = passed * 8e-6 / seconds
        else:
            del values["month_visitors_gb"], values["day_visitors_gb"]
        for metric, times in (("down_mbps", "down_x"), ("up_mbps", "up_x")):
            usual = ctx.usual(metric, "")
            if usual is not None:
                values[times] = values[metric] / max(usual, LEAST_USUAL)
                values[metric.replace("_mbps", "_usual_mbps")] = max(usual, LEAST_USUAL)
        self._sent.append((own[1], programs))
        rates = [(name, sent * 8e-6 / seconds) for name, sent in programs.most_common(SHOWN)]
        return [
            Reading(values, facts={"most": self._most()}),
            *(
                Reading({"program_up_mbps": rate}, subject=name) for name, rate in rates
                if rate >= WORTH_SHOWING_MBPS
            ),
        ]  # fmt: skip

    def _busy_up(self, ctx: Context) -> float:
        """What this computer sends only when it is busy, in Mbit/s."""
        if self._busy is None or ctx.now - self._busy[0] >= BUSY_EVERY_S:
            minutes = sorted(v for _, v in ctx.past("up_mbps", "", BUSY_HOURS, BUSY_HOURS * 60))
            enough = len(minutes) >= BUSY_LEAST_MINUTES
            rare = minutes[int(BUSY_SHARE * len(minutes))] if enough else 0.0
            self._busy = (ctx.now, max(LEAST_BUSY, rare))
        return self._busy[1]

    def _most(self) -> str:
        """Who sent at least half of it, in the words that end the alert, or nothing."""
        total = sum((programs for _, programs in self._sent), Counter())
        name, sent = next(iter(total.most_common(1)), ("", 0))
        return f". Most of it: {name}" if 2 * sent >= sum(up for up, _ in self._sent) > 0 else ""

    def _downloaded(self, now: float) -> int:
        """Bytes the model boxes finished downloading since they were last asked: the size of
        each model listed now that was not before. What a box holds when first seen is not
        counted. shortcut: a model updated under the same name, or the box's own system update,
        is not seen; upgrade when the box reports its downloads itself."""
        if self._boxes_at is not None and now - self._boxes_at < BOXES_EVERY_S:
            return 0
        self._boxes_at = now
        listed = installed_on_boxes()
        if listed is None:
            return 0
        known = self._load().setdefault("boxes", {})
        if not isinstance(known, dict):
            known = self._totals["boxes"] = {}
        gone = self._totals.setdefault("boxes_gone", {})
        if not isinstance(gone, dict):
            gone = self._totals["boxes_gone"] = {}
        new = 0
        for box, models in listed.items():
            was, missed = known.get(box), gone.get(box)
            if not isinstance(was, dict):
                known[box], self._changed = models, True
                continue
            new += sum(size for model, size in models.items() if model not in was)
            # A box starting again lists only what it has loaded so far, so a model leaves what
            # is known only once it has been missing for an hour; downloaded again after that,
            # it counts again. shortcut: a box listing no model at all reads as unplugged, so
            # one emptied of every model forgets none; upgrade if the listing names an empty box.
            missed = missed if isinstance(missed, dict) else {}
            missed = {model: missed.get(model, 0) + 1 for model in was if model not in models}
            missed = {model: times for model, times in missed.items() if times < FORGET_AFTER}
            held = {**{model: was[model] for model in missed}, **models}
            if (held, missed) != (was, gone.get(box, {})):
                known[box], gone[box], self._changed = held, missed, True
        return new

    def _boxes_shown(self, values: dict[str, Any]) -> None:
        """A computer that never had a model box plugged in shows no line for one."""
        if not (self._totals or {}).get("boxes"):
            del values["month_boxes_gb"], values["day_boxes_gb"]

    def _load(self) -> dict[str, Any]:
        if self._totals is None:
            try:
                self._totals = json.loads(state_path("traffic.json").read_text())
                for metric in (*MONTH, *DAY):
                    self._totals[metric] = float(self._totals.get(metric, 0.0))
                    if not math.isfinite(self._totals[metric]):
                        raise ValueError(metric)  # NaN would break the panel's JSON
            except (OSError, ValueError, TypeError, AttributeError):
                self._totals = {}  # none yet, or unreadable: counted from now
        return self._totals

    def _add(self, moved: tuple[int, int, int, int]) -> dict[str, float]:
        """Adds bytes (received, sent, passed on, downloaded by a model box) to this month's and
        today's totals and gives them in GB."""
        now = time.localtime(time.time())
        self._load()
        for period, metrics, form in (("month", MONTH, "%Y-%m"), ("day", DAY, "%Y-%m-%d")):
            if self._totals.get(period) != (this := time.strftime(form, now)):
                self._totals.update({period: this, **dict.fromkeys(metrics, 0.0)})
            for metric, bytes_ in zip(metrics, moved, strict=True):
                self._totals[metric] += bytes_ / 1e9
        if any(moved) or self._changed:
            self._changed = False
            try:
                settings.save(state_path("traffic.json"), self._totals)
            except OSError:
                pass  # a full disk: counted until the next restart
        return {m: round(self._totals[m], 3) for m in (*MONTH, *DAY)}
