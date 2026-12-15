"""Programs that crashed in the last day, and a computer that went down without shutting down."""

from __future__ import annotations

import json
import os
import time
from collections import Counter
from collections.abc import Iterable

from senses.checks import Check, Context, Every, Metric, Reading, Rule, output

DAY_S = 86400.0
#: What systemd-coredump files each crash under.
CRASHED = "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1"
#: Only the system writes here, so the name is the real one and nobody is building it right now.
#: A program under development crashes all day; those are counted and never named.
INSTALLED = ("/usr/", "/opt/", "/snap/", "/app/", "/nix/store/", "/var/lib/flatpak/")
#: What starts a program shut off from the rest of the disk that is still this computer's: a
#: shielded service, and an app or a part of one in a sandbox (`bwrap`, `flatpak-bwrap`). Any other
#: container is a person's, and /usr in it is not this computer's.
OURS = ("systemd", "init", "bwrap")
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
        "unnamed": Metric("In your own folders"),
        "crashes": Metric("Crashes"),
        "cut_off": Metric("Ended abruptly", "yes/no", keep=False),
    }
    rules = (
        Rule(
            "crashes", "A program keeps crashing",
            "{subject} crashed {crashes:.0f} times in the last 24 hours",
            warn=3, remind_s=DAY_S,
        ),
        Rule(
            "cut_off", "The computer went down without shutting down",
            "It froze, crashed or lost power around {subject}", warn=1, alert="cut_off",
            remind_s=DAY_S,
        ),
    )  # fmt: skip
    #: A day without a crash has no program to judge, which is how it should be.
    learns = True

    def __init__(self) -> None:
        self._cut_off = Every(3600, cut_off)

    def read(self, ctx: Context) -> Iterable[Reading]:
        values: dict[str, float] = {}
        programs: Counter[str] = Counter()
        if (found := crashed(ctx)) is not None:
            programs = Counter(os.path.basename(p) for p in found if p.startswith(INSTALLED))
            values = {"total": programs.total(), "unnamed": len(found) - programs.total()}
        readings = [Reading({"crashes": n}, p) for p, n in programs.items()]
        ended, up = self._cut_off(), uptime(ctx)
        # Told since this start, so it is the same one: not again when the journal does not answer
        # this time, or when the hour reads differently in another time zone.
        told = (
            key.partition(":")[2] for key, age in ctx.standing.items()
            if key.startswith(f"{self.id}.cut_off:") and up is not None and age <= up
        )  # fmt: skip
        ended = next(told, ended)
        if ended and up is not None and up < DAY_S:  # after a day it is old news
            readings.append(Reading({"cut_off": 1.0}, ended))
        elif ended is not None:
            values["cut_off"] = 0.0
        return [Reading(values), *readings] if values or readings else []


def uptime(ctx: Context) -> float | None:
    """Seconds since the computer started, time asleep included."""
    try:
        return float((ctx.root / "proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def crashed(ctx: Context) -> list[str] | None:
    """The program of each crash, or None on a computer that keeps no record of them. One that
    keeps it and does not answer is an error, so an alert about a program stands."""
    try:
        if "systemd-coredump" not in (ctx.root / "proc/sys/kernel/core_pattern").read_text():
            return None
    except OSError:
        return None
    lines = output(
        ["journalctl", CRASHED, "--since", "-24h", "--no-pager", "-q", "-o", "json",
         "--output-fields=COREDUMP_EXE,COREDUMP_CONTAINER_CMDLINE"]
    )  # fmt: skip
    if lines is None:
        raise OSError("the journal did not answer")
    paths = [_program(json.loads(line)) for line in lines.splitlines()]
    return [p for p in paths if os.path.basename(p) not in REPEATS]


def _program(crash: dict) -> str:
    """Its path, or nothing when that does not say which program of this computer it is."""
    path, outside = crash.get("COREDUMP_EXE"), crash.get("COREDUMP_CONTAINER_CMDLINE")
    # Missing for a program that was gone too soon, and no text when it is not UTF-8.
    if not isinstance(path, str):
        return ""
    words = outside.split() if isinstance(outside, str) else []
    starter = os.path.basename(words[0]) if words else "systemd"
    if not starter.endswith(OURS) and not path.startswith("/snap/"):
        return ""
    return path.removesuffix(" (deleted)")


def cut_off() -> str | None:
    """When the start before this one ended without a shutdown, and nothing when it shut down.
    None when that start's journal was not kept, may not be read or does not answer."""
    last = _before("SYSLOG_IDENTIFIER=systemd-journald", "-o", "cat")
    if not last:
        return None
    if last == "Journal stopped":
        return ""
    # Where /var/log is a disk of its own, it is let go before the journal's last line. That
    # the shutdown had begun is on it.
    begun = _before("_PID=1", "UNIT=multi-user.target", "JOB_TYPE=stop", "-o", "cat")
    if begun is None or begun:
        return None if begun is None else ""
    moment = _before("-o", "short-unix")
    if not moment:
        return None
    return time.strftime("%-d %B, %H:%M", time.localtime(float(moment.split()[0])))


def _before(*asked: str) -> str | None:
    """The last line of the start before this one that fits."""
    said = output(["journalctl", "-b", "-1", "-n", "1", "--no-pager", "-q", *asked])
    return None if said is None else said.strip()
