"""Programs that crashed in the last day, and a computer that went down without shutting down."""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Iterable

from senses.checks import Check, Context, Every, Metric, Reading, Rule, output

DAY_S = 86400.0
#: What systemd-coredump files each crash under.
CRASHED = "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1"
#: Only the system writes here, so the name is the real one and nobody is building it right now.
#: A program under development crashes all day; those are counted and never named.
INSTALLED = ("/usr/", "/opt/", "/snap/", "/app/", "/nix/store/", "/var/lib/flatpak/")
#: These end the way the program they ran did: its crash would be counted twice.
REPEATS = {"timeout", "strace"}


class Crashes(Check):
    id = "crashes"
    title = "Crashes"
    about = (
        "Installed programs that crashed in the last 24 hours, and whether the computer went "
        "down last time without shutting down."
    )
    interval_s = 60.0
    metrics = {
        "total": Metric("Crashes in 24 hours"),
        "unnamed": Metric("More, of programs in your own folders"),
        "crashes": Metric("Crashes in 24 hours"),
        "cut_off": Metric("Went down without shutting down", "yes/no", keep=False),
    }
    rules = (
        Rule(
            "crashes", "A program keeps crashing",
            "{subject} crashed {crashes:.0f} times in the last 24 hours",
            warn=3, remind_s=DAY_S,
        ),
        Rule(
            "cut_off", "The computer went down without shutting down",
            "Before its last start it froze, crashed or lost power", warn=1, alert="cut_off",
            remind_s=DAY_S,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._cut_off = Every(3600, cut_off)

    def read(self, ctx: Context) -> Iterable[Reading]:
        values: dict[str, float] = {}
        programs: Counter[str] = Counter()
        if (found := crashed(ctx)) is not None:
            programs = Counter(os.path.basename(p) for p in found if p.startswith(INSTALLED))
            values = {"total": programs.total(), "unnamed": len(found) - programs.total()}
        # A day after the start it is old news.
        if (ended := self._cut_off()) is not None:
            values["cut_off"] = float(ended and ctx.now < DAY_S)
        if not values:
            return []
        return [Reading(values), *(Reading({"crashes": n}, p) for p, n in programs.items())]


def crashed(ctx: Context) -> list[str] | None:
    """The program of each crash, or None on a computer that keeps no record of them."""
    try:
        if "systemd-coredump" not in (ctx.root / "proc/sys/kernel/core_pattern").read_text():
            return None
    except OSError:
        return None
    lines = output(
        ["journalctl", CRASHED, "--since", "-24h", "--no-pager", "-q", "-o", "json",
         "--output-fields=COREDUMP_EXE"]
    )  # fmt: skip
    if lines is None:
        return None
    # The path is missing for a program that was gone too soon, and no text when it is not UTF-8.
    paths = [json.loads(line).get("COREDUMP_EXE") for line in lines.splitlines()]
    paths = [p.removesuffix(" (deleted)") if isinstance(p, str) else "" for p in paths]
    return [p for p in paths if os.path.basename(p) not in REPEATS]


def cut_off() -> bool | None:
    """Whether the start before this one ended without the journal being closed, the last thing
    but one a shutdown does. None when that journal was not kept or may not be read."""
    last = output(
        ["journalctl", "-b", "-1", "SYSLOG_IDENTIFIER=systemd-journald", "-n", "1", "--no-pager",
         "-q", "-o", "cat"]
    )  # fmt: skip
    return last.strip() != "Journal stopped" if last and last.strip() else None
