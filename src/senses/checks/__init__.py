"""What a health check is: something that returns numbers, and the lines those numbers cross.

A check reads; it never decides. `read(ctx)` returns one `Reading` per thing it looked at
(one disk, one service), each holding only the numbers this computer really gave: a figure
it cannot give is left out, never guessed. Its `rules` say which numbers matter, and
`senses.health` applies them, so every check gets the same holding, clearing and reminders.

Core checks are listed in `core()`, and `own` makes the ones a computer adds for itself. Another
package adds its own by offering a module with a `checks()` function that returns a list of
`Check`, named in `PRONIS_SENSES_CHECKS` (an addon's `[senses]` table ends up there).
"""

from __future__ import annotations

import importlib
import math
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
    #: "yes/no" is a state: 1 while it is so, 0 while it is not. Its lines cannot be moved.
    unit: str = ""
    #: Kept in the history, so it gets a 24-hour line and a normal range.
    keep: bool = True
    #: A total that starts again each day (what was received today): the panel also draws a bar
    #: a day, each the highest the figure reached that day. Needs `keep`.
    daily: bool = False


@dataclass(frozen=True)
class Rule:
    """The lines one number crosses. `below` means low is bad.

    A level is raised once the number reaches its line for `hold_s`, and it stays raised until
    the number is back past the line by `margin`, so a reading hovering at a line neither
    flaps nor restarts the wait. `also` is a second number that must be on the bad side of its
    own line too, in the same direction; a line the person moved to alert sooner does without it.
    That line is a number, or the name of the figure that holds it on this computer.
    `person_sets` is a warning no default fits (a data allowance): it is off until the person sets
    it. `usual` names the figure that holds what is usual for a ratio's metric, so the panel can
    say what the line comes to in the figure's own unit; `usual_of` is the metric that usual is
    learned for, which the person may set by hand instead. With `sooner`, `hold_s` is the wait at
    the lines, and it shrinks as the numbers pass them: twice past both, half the wait.
    """

    metric: str
    title: str
    text: str
    warn: float | None = None
    critical: float | None = None
    below: bool = False
    margin: float = 0.0
    hold_s: float = 0.0
    also: tuple[str, float | str] | None = None
    #: Rules of one check that share a name raise one alert between them.
    alert: str = ""
    #: The least time between two notices about the same alert.
    remind_s: float = 6 * 3600.0
    person_sets: bool = False
    usual: str = ""
    usual_of: str = ""
    sooner: bool = False


@dataclass(frozen=True)
class Reading:
    values: Mapping[str, float]
    #: Which disk, service or container, when a check looks at several.
    subject: str = ""
    #: False for figures measured earlier and only shown again: the history has them already.
    fresh: bool = True
    #: Words a rule's sentence can use beside the numbers. Kept only in the alert they end up in.
    facts: Mapping[str, str] = field(default_factory=dict)


@dataclass
class Context:
    """What a check may read. `root` is `/` except under test."""

    root: Path = Path("/")
    #: The machine adapter's own latest reading, so no vital is read twice.
    vitals: Mapping[str, Any] = field(default_factory=dict)
    #: `past(metric, subject, hours, points)` -> [(wall time, value)], oldest first, off the
    #: history, averaged down to about `points` (96 unless given).
    past: Callable[..., list[tuple[float, float]]] = lambda *_: []
    #: `usual(metric, subject)`: the middle value at this hour of this kind of day, or None
    #: while that is still being learned.
    usual: Callable[[str, str], float | None] = lambda *_: None
    #: This check's open alerts, by key: for how many seconds each has been open. What a check
    #: counted itself is gone when the runner restarts; this is not.
    standing: Mapping[str, float] = field(default_factory=dict)
    #: The subjects of this check's open alerts the person called expected, and for how many
    #: seconds: a check that keeps a list of what it knows can take them in.
    expected: Mapping[str, float] = field(default_factory=dict)
    #: Seconds since the computer started, time asleep left out: they only move forward, for a
    #: check that measures how long.
    now: float = 0.0
    #: `say(title, body, quiet=False)` puts one line in the cockpit's Activity panel and says
    #: whether it went out; None where the runner has no sender. For a check that tells a
    #: happening (someone signing in), as the alerts tell a condition.
    say: Callable[..., bool] | None = None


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
    #: Its lines may have nothing to judge yet (still learning, a card asleep), and that is
    #: fine. For any other check it means this computer cannot give the figure.
    learns: bool = False
    #: Each thing it lists has a switch of its own, whose position is the reading's `on`.
    picks: bool = False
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
    from senses.checks.crashes import Crashes
    from senses.checks.disk import Disk
    from senses.checks.graphics import Graphics
    from senses.checks.heat import Heat
    from senses.checks.memory import Memory
    from senses.checks.network import Network
    from senses.checks.services import Services
    from senses.checks.speed import Speed
    from senses.checks.traffic import Traffic
    from senses.checks.web import Web

    return [
        Disk(), Memory(), Heat(), Graphics(), Network(), Speed(), Traffic(), Services(),
        Crashes(), Web(),
    ]  # fmt: skip


def _judgeable(check: Check) -> None:
    """Says what the runner could not judge by, before it is asked to."""
    words = [check.id, check.title, check.about, check.blames]
    for name, metric in check.metrics.items():
        words += [name, metric.label, metric.unit]
    numbers = [check.interval_s, check.timeout_s]
    flags = [check.on_by_default, check.learns, check.picks]
    flags += [flag for metric in check.metrics.values() for flag in (metric.keep, metric.daily)]
    flags += [flag for rule in check.rules for flag in (rule.below, rule.person_sets, rule.sooner)]
    figures = set()
    for rule in check.rules:
        words += [rule.metric, rule.title, rule.text, rule.alert, rule.usual, rule.usual_of]
        numbers += [rule.margin, rule.hold_s, rule.remind_s]
        numbers += [line for line in (rule.warn, rule.critical) if line is not None]
        figures.add(rule.metric)
        if rule.usual:
            figures.add(rule.usual)
        if rule.usual_of:
            figures.add(rule.usual_of)
        if rule.also:
            metric, line = rule.also
            figures.add(metric)
            if isinstance(line, str):
                figures.add(line)
            else:
                numbers.append(line)
    for flag in flags:
        if not isinstance(flag, bool):
            raise ValueError(f"the check {check.id} has {flag!r} where yes or no belongs")
    for word in words:
        if not isinstance(word, str):
            raise ValueError(f"the check {check.id} has {word!r} where words belong")
        word.encode()  # half a character cannot be written down
    if odd := figures - check.metrics.keys():
        raise ValueError(
            f"the check {check.id} has a rule for {min(odd)!r}, which is none of its figures"
        )
    for number in numbers:
        if not isinstance(number, (int, float)) or not math.isfinite(number):
            raise ValueError(f"the check {check.id} has {number!r} where a number belongs")
    judged = [rule.metric for rule in check.rules]
    if twice := next((metric for metric in judged if judged.count(metric) > 1), None):
        # They would share one level, and each would lower what the other raised.
        raise ValueError(
            f"the check {check.id} has two rules about {twice!r}: put `warn` and `critical` in one"
        )
    for rule in check.rules:
        if rule.remind_s < 60:
            raise ValueError(
                f"the check {check.id} reminds after {rule.remind_s} s, and 60 is the least"
            )


def said(exc: BaseException) -> str:
    """An error in words. A check raises these two with a sentence for the panel; any other kind
    says little without its name. An addon's own kind can break while it is asked for words."""
    kind = type(exc).__name__
    try:
        words = str(exc)
    except Exception:  # noqa: BLE001
        return kind
    if type(exc) in (RuntimeError, ValueError):
        return words or kind
    return f"{kind}: {words}"


def added(modules: Iterable[str]) -> list[Check]:
    """The checks other packages bring, by module. One that cannot be loaded is shown with the
    reason and costs only itself."""
    # shortcut: one that hangs while it is imported holds up the runner's start; import it in a
    # thread with a limit once addons come from people we do not know.
    from senses.checks.own import Broken

    found: dict[str, Check] = {check.id: check for check in core()}
    before = len(found)
    for name in modules:
        try:
            mine = {check.id: check for check in importlib.import_module(name).checks()}
            if twice := sorted(mine.keys() & found.keys()):
                raise ValueError(f"there is already a check called {twice[0]}")
            for check in mine.values():
                _judgeable(check)
        except (Exception, SystemExit) as exc:  # noqa: BLE001 - another package's fault stays its own
            spare = name.replace(".", "-")
            mine = {spare: Broken(spare, name, said(exc))}
        found.update(mine)
    return list(found.values())[before:]
