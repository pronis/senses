"""What a health check is: something that returns numbers, and the lines those numbers cross.

A check reads; it never decides. `read(ctx)` returns one `Reading` per thing it looked at
(one disk, one service), each holding only the numbers this computer really gave: a figure
it cannot give is left out, never guessed. Its `rules` say which numbers matter, and
`senses.health` applies them, so every check gets the same holding, clearing and reminders.

Core checks are listed in `core()`. Another package adds its own by offering a module with a
`checks()` function that returns a list of `Check`.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

WARN, CRITICAL = 1, 2
COMMAND_TIMEOUT_S = 8.0


@dataclass(frozen=True)
class Metric:
    label: str
    unit: str = ""
    #: Kept in the history, so it gets a 24-hour line and a normal range.
    keep: bool = True


@dataclass(frozen=True)
class Rule:
    """The lines one number crosses. `below` means low is bad.

    A level is raised once the number reaches its line for `hold_s`, and it stays raised until
    the number is back past the line by `margin`, so a reading hovering at a line neither
    flaps nor restarts the wait. `also` is a second number that must be on the bad side of its
    own line too, in the same direction; a line the person moved to alert sooner does without it.
    """

    metric: str
    title: str
    text: str
    warn: float | None = None
    critical: float | None = None
    below: bool = False
    margin: float = 0.0
    hold_s: float = 0.0
    also: tuple[str, float] | None = None
    #: Rules of one check that share a name raise one alert between them.
    alert: str = ""
    #: The least time between two notices about the same alert.
    remind_s: float = 6 * 3600.0


@dataclass(frozen=True)
class Reading:
    values: Mapping[str, float]
    #: Which disk, service or container, when a check looks at several.
    subject: str = ""


@dataclass
class Context:
    """What a check may read. `root` is `/` except under test."""

    root: Path = Path("/")
    #: The machine adapter's own latest reading, so no vital is read twice.
    vitals: Mapping[str, Any] = field(default_factory=dict)
    #: `past(metric, subject, hours)` -> [(wall time, value)], oldest first, off the history.
    past: Callable[[str, str, float], list[tuple[float, float]]] = lambda *_: []
    #: This check's open alerts, by key: for how many seconds each has been open. What a check
    #: counted itself is gone when the runner restarts; this is not.
    standing: Mapping[str, float] = field(default_factory=dict)
    #: Seconds since the computer started, time asleep left out: they only move forward, for a
    #: check that measures how long.
    now: float = 0.0


class Check:
    """One thing to look after. A subclass sets the fields and writes `read`."""

    id: str = ""
    title: str = ""
    #: One sentence for the panel: what is read, and from where.
    about: str = ""
    interval_s: float = 60.0
    timeout_s: float = 20.0
    on_by_default: bool = True
    #: What an agent's terminal tab can be using too much of when this check alerts: "memory",
    #: "cpu", or "" when no tab is the cause. The cockpit finds the tab; nothing here does.
    blames: str = ""
    metrics: Mapping[str, Metric] = {}
    rules: Sequence[Rule] = ()

    def read(self, ctx: Context) -> Iterable[Reading]:
        raise NotImplementedError


class Every:
    """Runs a slower read at most once per `seconds` inside a check that runs more often."""

    def __init__(self, seconds: float, read: Callable[[], Any]) -> None:
        self._seconds, self._read = seconds, read
        self._at: float | None = None
        self._value: Any = None

    def __call__(self) -> Any:
        now = time.monotonic()
        if self._at is None or now - self._at >= self._seconds:
            self._value, self._at = self._read(), now
        return self._value


def output(argv: Sequence[str], timeout_s: float = COMMAND_TIMEOUT_S) -> str | None:
    """What a command printed, or None when this computer cannot answer: no such program, no
    permission, an error exit, or no answer in time."""
    try:
        done = subprocess.run(  # noqa: S603 - an argument list, never a shell
            list(argv), capture_output=True, text=True, errors="replace", timeout=timeout_s,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def core() -> list[Check]:
    from senses.checks.disk import Disk
    from senses.checks.heat import Heat
    from senses.checks.memory import Memory
    from senses.checks.services import Services

    return [Disk(), Memory(), Heat(), Services()]
