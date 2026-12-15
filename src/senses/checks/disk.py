"""Free space on the disks this computer keeps its files on, and how fast it is going."""

from __future__ import annotations

import os
import statistics
from collections.abc import Iterable
from itertools import combinations

from senses.checks import Check, Context, Metric, Reading, Rule

GB = 1e9
DAY_S = 86400.0
#: A trend needs a day of history; the last three days are what it is drawn from.
TREND_MIN_S, TREND_HOURS = DAY_S, 72.0
#: "Not filling up" as a number, so an alert about filling up can clear.
NEVER_DAYS = 365.0
#: A large disk at 8% free still has plenty: no line below counts above this much free space.
PLENTY_GB = 100.0
#: And a small disk or a /boot of its own is not nearly full for being small: the line in GB
#: counts only below this share free, where the percentage warns too.
ROOMY_PCT = 10.0
#: On a partition smaller than this, one update is a fifth of it: a step, not a rate.
TREND_LEAST_GB = 20.0
#: A large temporary file comes and goes within minutes. Under 10 GB there is no time to wait.
BRIEF_S = 600.0


def mounts(root) -> list[str]:
    """The mount points of real disks, the largest view of each: a container layer, a snap or a
    bind mount of a disk already listed is the same space counted twice."""
    try:
        lines = (root / "proc/self/mounts").read_text().splitlines()
    except OSError:
        return []
    seen: dict[str, str] = {}
    for line in lines:
        source, point, kind, options = line.split()[:4]
        if not source.startswith("/dev/") or source.startswith("/dev/loop"):
            continue
        if kind in ("squashfs", "iso9660", "vfat") or "ro" in options.split(","):
            continue
        point = point.replace("\\040", " ")
        if point.startswith(("/media/", "/run/media/")):
            continue  # a stick or a backup drive is full because someone filled it
        if source not in seen or len(point) < len(seen[source]):
            seen[source] = point
    return sorted(seen.values())


class Disk(Check):
    id = "disk"
    title = "Disk space"
    about = "Free space on each disk, and how many days until it is full at the current rate."
    interval_s = 60.0
    metrics = {
        "free_pct": Metric("Free", "%"),
        "free_gb": Metric("Free space", "GB"),
        "days_left": Metric("Full in", "days", keep=False),
        "drive_c": Metric("Drive temperature", "°C"),
    }
    rules = (
        Rule(
            "free_pct", "Disk nearly full", "{free_gb:.0f} GB free on {subject} ({free_pct:.0f}%)",
            warn=10, critical=5, below=True, margin=1, hold_s=BRIEF_S,
            also=("free_gb", PLENTY_GB), remind_s=24 * 3600,
        ),
        Rule(
            "free_gb", "Disk nearly full", "{free_gb:.0f} GB free on {subject}",
            critical=10, below=True, margin=2, also=("free_pct", ROOMY_PCT),
            remind_s=24 * 3600,
        ),
        Rule(
            "days_left", "Disk filling up",
            "{subject} is full in about {days_left:.0f} days at the current rate",
            critical=3, below=True, margin=1, hold_s=BRIEF_S, also=("free_gb", PLENTY_GB),
            remind_s=24 * 3600,
        ),
    )  # fmt: skip

    def read(self, ctx: Context) -> Iterable[Reading]:
        for point in mounts(ctx.root):
            space = self.space(point)
            if space is None:
                continue
            free, usable = space
            values = {"free_pct": 100 * free / usable, "free_gb": free / GB}
            if usable >= TREND_LEAST_GB * GB:
                days = days_left(ctx.past("free_gb", point, TREND_HOURS), free / GB)
                if days is not None:
                    values["days_left"] = days
            yield Reading(values, subject=point)
        if (celsius := drive_temperature(ctx.root)) is not None:
            yield Reading({"drive_c": celsius}, subject="NVMe drive")

    @staticmethod
    def space(point: str) -> tuple[int, int] | None:
        """Bytes free to the person and bytes they could use in all, as `df` counts them."""
        try:
            fs = os.statvfs(point)
        except OSError:
            return None
        free = fs.f_bavail * fs.f_frsize
        usable = free + (fs.f_blocks - fs.f_bfree) * fs.f_frsize
        return (free, usable) if usable else None


def days_left(past: list[tuple[float, float]], free_gb: float) -> float | None:
    if not past or past[-1][0] - past[0][0] < TREND_MIN_S:
        return None
    # The middle of the rates between every two moments: one large file that came, or came and
    # went, changes few of them, where first against last would call it the daily rate.
    per_day = -statistics.median(
        (b - a) / (end - start) * DAY_S for (start, a), (end, b) in combinations(past, 2)
    )
    return min(NEVER_DAYS, free_gb / per_day) if per_day > 0 else NEVER_DAYS


def drive_temperature(root) -> float | None:
    hottest = None
    for chip in sorted((root / "sys/class/hwmon").glob("hwmon*")):
        try:
            if (chip / "name").read_text().strip() != "nvme":
                continue
            celsius = int((chip / "temp1_input").read_text()) / 1000
        except (OSError, ValueError):
            continue
        hottest = celsius if hottest is None else max(hottest, celsius)
    return hottest
