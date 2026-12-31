"""The system's own services: one that stopped or keeps restarting, one that logs error after
error while looking fine, and one that holds too much memory."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from senses.checks import Check, Context, Every, Metric, Reading, Rule, output
from senses.checks.memory import fields

#: A service that crashed again within this long is the same trouble, not a new one.
SETTLED_S = 300.0
PROPERTIES = (
    "Id,Type,ActiveState,SubState,NRestarts,TriggeredBy,WantedBy,ConditionResult,"
    "ExecMainStatus,RestartPreventExitStatus,ControlGroup"
)
#: No one size is too much for these: the first three hold a model, and a background job may need
#: gigabytes for a while (the scheduler starts one only when its usual peak fits).
LARGE_BY_DESIGN = (
    "pronis-llama", "pronis-whisper", "pronis-rpc-worker", "pronis-scheduler", "pronis-job-",
)  # fmt: skip
#: Below this a service has nothing to report, and the panel only counts it.
WORTH_SHOWING_GB = 1.0


class Services(Check):
    id = "services"
    title = "Background services"
    about = (
        "Services that stopped or keep restarting, the errors each logged in an hour, and the "
        "memory held by each that holds 1 GB or more."
    )
    interval_s = 30.0
    metrics = {
        "down_min": Metric("Down for", "min", keep=False),
        "errors_h": Metric("Errors in an hour", "", keep=False),
        "held_gb": Metric("Memory held", "GB", keep=False),
        "down": Metric("Services down"),
    }
    rules = (
        Rule(
            "down_min", "A background service is down",
            "{subject} has been stopped or restarting for {down_min:.0f} min",
            warn=1, critical=10, alert="down",
        ),
        Rule(
            "errors_h", "A background service keeps failing at something",
            "{subject} logged {errors_h:.0f} errors in an hour",
            warn=100, margin=50, alert="errors", remind_s=24 * 3600,
        ),
        Rule(
            "held_gb", "A background service holds too much memory",
            "{subject} holds {held_gb:.1f} GB, RAM and swap together",
            warn=3, critical=5, margin=0.5, hold_s=600, alert="memory", remind_s=24 * 3600,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._errors = Every(300, errors)
        self._trouble: dict[str, tuple[float, float]] = {}  # unit -> first seen, last seen
        self._restarts: dict[str, int] = {}

    def read(self, ctx: Context) -> Iterable[Reading]:
        shown = output(
            ["systemctl", "--user", "show", "pronis*.service", "-p", PROPERTIES, "--no-pager"]
        )
        if shown is None:
            return []
        logged = self._errors()
        readings, down = [], 0
        listed = units(shown)
        # A finished timer job can drop out of systemctl's glob. It then never gets a
        # healthy row to end the previous failure before the next run.
        for name in self._trouble.keys() - {unit["Id"] for unit in listed}:
            if ctx.now - self._trouble[name][1] >= SETTLED_S:
                del self._trouble[name]
        for unit in listed:
            name = unit["Id"]
            open_s = ctx.standing.get(f"{self.id}.down:{name.removesuffix('.service')}")
            minutes = self._down_for(name, unit, ctx.now, open_s)
            down += minutes > 0
            values = {"down_min": minutes}
            if logged is not None:
                values["errors_h"] = logged.get(name, 0)
            if (gb := held(ctx.root, unit)) is not None and gb >= WORTH_SHOWING_GB:
                values["held_gb"] = gb
            readings.append(Reading(values, subject=name.removesuffix(".service")))
        return [*readings, Reading({"down": down})]

    def _down_for(
        self, name: str, unit: dict[str, str], now: float, open_s: float | None
    ) -> float:
        if open_s is not None and name not in self._trouble and is_down(unit):
            # The runner was restarted; the alert opened after a minute of this trouble. `now`
            # counts from the computer's start: the hours it was off are not the service's.
            # An open alert stands for a minute at least, also when that start was seconds ago.
            self._trouble[name] = (min(max(0.0, now - open_s - 60), now - 60), now)
        restarts = int(unit.get("NRestarts") or 0)
        again = restarts > self._restarts.get(name, restarts)
        self._restarts[name] = restarts
        if is_down(unit) or again:
            first = self._trouble.get(name, (now, now))[0]
            self._trouble[name] = (first, now)
        elif name in self._trouble and now - self._trouble[name][1] >= SETTLED_S:
            del self._trouble[name]
        if name not in self._trouble:
            return 0.0
        first, last = self._trouble[name]
        # One restart that worked is over the moment it worked.
        return (last - first) / 60


def units(shown: str) -> list[dict[str, str]]:
    blocks = (block.splitlines() for block in shown.strip().split("\n\n"))
    parsed = (dict(line.split("=", 1) for line in block if "=" in line) for block in blocks)
    return [unit for unit in parsed if unit.get("Id")]


def held(root: Path, unit: dict[str, str]) -> float | None:
    """GB a service holds in RAM and swap. The files it read are left out, since the kernel drops
    those by itself. A page that is in RAM and in swap at once counts once, and so does one that
    swap keeps compressed in RAM."""
    group = unit.get("ControlGroup", "").lstrip("/")
    if not group or unit["Id"].startswith(LARGE_BY_DESIGN):
        return None
    folder = root / "sys/fs/cgroup" / group
    stat = fields(folder / "memory.stat")
    try:
        swap = int((folder / "memory.swap.current").read_text())
        twice = stat.get("swapcached", 0) + stat.get("zswap", 0)
        size = stat["anon"] + stat["shmem"] + stat["kernel"] + swap - twice
    except (OSError, ValueError, KeyError):
        return None
    return size / 1024**3


def is_down(unit: dict[str, str]) -> bool:
    # 127 is the shell finding no program. A unit that names it as a reason to stay stopped runs
    # an optional app this box does not have (aw-sync without ActivityWatch): nothing is broken.
    if (
        unit.get("ExecMainStatus") == "127"
        and "127" in unit.get("RestartPreventExitStatus", "").split()
        and unit.get("ActiveState") == "failed"
    ):
        return False
    state = unit.get("ActiveState")
    if state == "failed" or unit.get("SubState") == "auto-restart":
        return True
    # Stopped counts only for one that should be up: not a job that ran and ended, not one a
    # socket or timer starts, not one whose own condition keeps it off.
    return (
        state == "inactive"
        and unit.get("Type") != "oneshot"
        and not unit.get("TriggeredBy")
        and unit.get("ConditionResult") == "yes"
        and "pronis.target" in unit.get("WantedBy", "").split()
    )


def errors() -> Counter[str] | None:
    """Errors per unit in the last hour. Asked for the whole journal, then counted here:
    naming the units with a pattern made journalctl read 18 s instead of 0.04 s."""
    lines = output(
        ["journalctl", "--user", "-p", "err", "--since", "-1h", "--no-pager", "-q",
         "-o", "json", "--output-fields=_SYSTEMD_USER_UNIT"]
    )  # fmt: skip
    if lines is None:
        return None
    return Counter(json.loads(line).get("_SYSTEMD_USER_UNIT") or "" for line in lines.splitlines())
