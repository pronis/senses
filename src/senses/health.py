"""Runs the checks, holds each number against its lines, and keeps the alerts.

Code decides all of it. One thread owns the alerts; each check reads in a thread of its own,
so one that hangs is shown as not answering and delays nothing else. An alert lives in memory
first: when the disk is too full to write the history, the alert about it is still raised.
"""

from __future__ import annotations

import logging
import queue
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from senses import settings
from senses.checks import CRITICAL, WARN, Check, Context, Reading, Rule, own, said
from senses.history import DAY_S, LEAST_SPREAD, History, metric_name

#: How often the panel's copy is written when no alert changed.
SAVE_S = 15.0
#: A notice that could not be sent is tried again this much later.
RETRY_S = 60.0
#: More new alerts of one kind than this are one notice: forty would each wait for the last.
AT_ONCE = 3
#: An alert back sooner than this is the same trouble, and keeps its reminder's wait; after
#: that long a quiet it is a new one.
AGAIN_S = 3600.0
#: The runner writes every 15 s; a copy older than this means it is not running.
STALE_S = 60.0
#: How many days of bars a total that starts again each day gets in the panel.
DAYS_SHOWN = 31
#: `also` lets go this far past its line, so the pair does not flap on the second number.
ALSO_SLACK = 0.1
#: Past this it is no figure of a computer, and the history cannot hold a whole number that large.
LARGEST = 2**53
#: A figure this long gone from a check that still answers (the Wi-Fi signal, on a cable) takes
#: its alert with it.
GONE_S = 300.0

log = logging.getLogger("senses.health")


@dataclass
class Latch:
    """Where one rule stands for one subject: since when each line has been crossed, and
    which of them have been crossed long enough."""

    since: dict[int, float] = field(default_factory=dict)
    raised: set[int] = field(default_factory=set)
    #: Since when, and in how many answers running, the figure has been missing.
    gone_since: float = 0.0
    missed: int = 0
    #: When the last figure came, for a wait that counts how much and not only how long.
    read_at: float | None = None

    @property
    def level(self) -> int:
        return max(self.raised, default=0)

    def update(
        self, rule: Rule, lines: Mapping[int, float | None], values: Mapping[str, float], now: float
    ) -> None:
        """A number this computer did not give this once leaves the rule as it stood. Missing
        twice it starts a wait again, and missing for `GONE_S` it ends the alert."""
        value = values.get(rule.metric)
        other = values.get(rule.also[0]) if rule.also else None
        second = _second(rule, values)
        if value is None:
            self.read_at = None  # nobody knows how much went by meanwhile
            self.gone_since = self.gone_since if self.missed else now
            self.missed += 1
            if self.missed > 1:
                over = now - self.gone_since >= GONE_S
                for level in list(self.since):
                    if over or level not in self.raised:
                        self._drop(level)
            return
        self.missed = 0
        passed, self.read_at = now - (now if self.read_at is None else self.read_at), now
        sign = -1 if rule.below else 1
        shipped = {WARN: rule.warn, CRITICAL: rule.critical}
        for level, line in lines.items():
            if line is None:
                self._drop(level)
                continue
            # The second number keeps the shipped line from crying wolf. A line the person moved
            # to alert sooner is what they asked for, and counts without it.
            own = shipped[level]
            also = None if own is not None and sign * line < sign * own else rule.also
            reached = sign * value >= sign * line and not (also and None in (other, second))
            gone = sign * value < sign * line - rule.margin
            if also and other is not None and second is not None:
                reached = reached and sign * other >= sign * second
                gone = gone or sign * other < sign * second - ALSO_SLACK * abs(second)
            if reached:
                self.since.setdefault(level, now)
                if rule.sooner:
                    # Time at three times the line counts three times; of two lines, the one
                    # passed the least says how far past.
                    past = value / line if line else 1.0
                    if also and other is not None and second:
                        past = min(past, other / second)
                    self.since[level] -= passed * max(0.0, past - 1)
            elif gone:
                self._drop(level)
            if level in self.since and now - self.since[level] >= rule.hold_s:
                self.raised.add(level)

    def _drop(self, level: int) -> None:
        self.since.pop(level, None)
        self.raised.discard(level)


@dataclass
class Watch:
    """One check and what the runner knows of it."""

    check: Check
    entry: str = ""  # for a check from senses.json: what it said there
    on: bool = False
    started: float | None = None  # the read in flight, if any
    due: float = float("-inf")
    at: float | None = None  # wall time of the last answer
    error: str = ""
    readings: list[Reading] = field(default_factory=list)
    latches: dict[tuple[str, str], Latch] = field(default_factory=dict)  # (metric, subject)

    def alert_key(self, rule: Rule, subject: str) -> str:
        name = f"{self.check.id}.{rule.alert}" if rule.alert else self.check.id
        return f"{name}:{subject}" if subject else name


def _thread(job: Callable[[], None]) -> None:
    threading.Thread(target=job, daemon=True, name="senses-check").start()


class Runner:
    """`tick()` is called every few seconds by the machine adapter, with its vitals.

    `notify(alert)` sends one notice and says whether it went out; `say(title, body, quiet)`
    does the same for a line a check tells by itself.
    """

    def __init__(
        self,
        checks: Sequence[Check],
        history: History,
        settings_file: Path,
        *,
        root: Path = Path("/"),
        notify: Callable[[dict[str, Any]], bool] | None = None,
        say: Callable[..., bool] | None = None,
        start: Callable[[Callable[[], None]], None] = _thread,
    ) -> None:
        self._watches = {check.id: Watch(check) for check in checks}
        self._history = history
        self._settings_file = settings_file
        self._root = root
        self._notify = notify
        self._say = say
        self._start = start
        self._answers: queue.SimpleQueue[tuple[Watch, float, list[Reading] | BaseException]]
        self._answers = queue.SimpleQueue()
        self._minute: int | None = None
        self._sums: dict[str, tuple[float, int, float]] = {}
        self._saved = float("-inf")
        self._retry: dict[str, float] = {}
        self._complaints: dict[str, float] = {}
        self._alerts: dict[str, dict[str, Any]] = {}
        self._dirty: set[str] = set()
        #: Alerts that are over, until that is written.
        self._closing: list[dict[str, Any]] = []
        # What the runner before went by, for when the file is damaged by now.
        self._settings = settings.as_left(history.checks()[1])
        self._notices = history.last_notices()
        self._core = tuple(self._watches)
        with suppress(settings.SettingsError):
            self._settings = settings.load(settings_file)
        self._add_own(self._settings)
        for alert in history.alerts(open_only=True, limit=10_000):
            self._alerts[alert["key"]] = alert
            self._restore(alert)

    def _restore(self, alert: dict[str, Any]) -> None:
        """An alert open when the runner stopped is still standing: its rules pick up where
        they were, with no second wait and no false "resolved" in between."""
        watch = self._watches.get(alert["check"])
        for metric, level in alert["rules"].items() if watch else ():
            latch = Latch()
            for line in range(WARN, level + 1):
                latch.since[line] = float("-inf")
                latch.raised.add(line)
            watch.latches[metric, alert["subject"]] = latch

    def move(self, history: History, at: float | None = None) -> None:
        """Onto a history that could not be opened before: the alerts standing now go on in
        their rows there, and one it still holds open that no longer stands is over."""
        at = time.time() if at is None else at
        before = {alert["key"]: alert for alert in history.alerts(open_only=True, limit=10_000)}
        for key, alert in self._alerts.items():
            row = before.pop(key, None)
            alert["id"] = row and row["id"]
            if row:
                alert["opened_at"] = row["opened_at"]
                alert["critical_at"] = row["critical_at"] or alert["critical_at"]
            self._dirty.add(key)
        self._closing += [{**alert, "resolved_at": at} for alert in before.values()]
        self._history.close()
        self._history = history

    # -- one tick ----------------------------------------------------------------------------

    def tick(
        self, vitals: Mapping[str, Any], now: float | None = None, at: float | None = None
    ) -> None:
        now = time.monotonic() if now is None else now
        at = time.time() if at is None else at
        self._read_settings(now)
        for watch in self._watches.values():
            self._drive(watch, vitals, now, at)
        while not self._answers.empty():
            self._take(*self._answers.get(), now, at)
        changed = self._judge(at)
        self._tell(at)
        self._keep(now, at, changed)

    def _read_settings(self, now: float) -> None:
        try:
            self._settings = settings.load(self._settings_file)
            self._add_own(self._settings)
        except settings.SettingsError as exc:
            # The last good settings stay in force; the panel shows the same sentence.
            self._complain("settings", now, "%s; keeping the settings read before", exc)

    def _add_own(self, data: Mapping[str, Any]) -> None:
        """The checks this computer's file adds: a new or changed entry starts afresh, one taken
        out stops, and its alerts end with it."""
        wanted = own.load(data, self._core)
        kept = {name: watch for name, watch in self._watches.items() if name in self._core}
        for name, (entry, make) in wanted.items():
            watch = self._watches.get(name)
            kept[name] = watch if watch and watch.entry == entry else Watch(make(), entry)
        self._watches = kept

    def _drive(self, watch: Watch, vitals: Mapping[str, Any], now: float, at: float) -> None:
        check = watch.check
        watch.on = settings.switched(self._settings, check.id, check.on_by_default)
        if not watch.on:
            watch.readings, watch.error, watch.at = [], "", None
            watch.latches.clear()
            watch.due = float("-inf")
            return
        if watch.started is not None:
            if now - watch.started > check.timeout_s:
                watch.error = f"no answer in {check.timeout_s:.0f} s"
            return  # never a second read behind one that hangs
        if now < watch.due:
            return
        watch.started, watch.due = now, now + check.interval_s
        standing = {
            key: at - alert["opened_at"]
            for key, alert in self._alerts.items() if alert["check"] == check.id
        }  # fmt: skip
        expected = self._expected(check.id, at) if standing else {}
        ctx = Context(root=self._root, vitals=dict(vitals), past=self._past(check.id),
                      usual=self._usual(check.id), standing=standing, expected=expected,
                      now=now, say=self._say)  # fmt: skip

        def job() -> None:
            try:
                answer: list[Reading] | BaseException = _sound(check, check.read(ctx))
            except (Exception, SystemExit) as exc:  # noqa: BLE001 - shown, not fatal
                answer = exc
            self._answers.put((watch, now, answer))

        self._start(job)

    def _expected(self, check: str, at: float) -> dict[str, float]:
        try:
            acts = self._history.acts()
        except sqlite3.Error:
            return {}
        return {
            alert["subject"]: at - act["at"]
            for key, alert in self._alerts.items()
            if alert["check"] == check and (act := acts.get(key)) and act["until"] is None
        }

    def _past(self, check: str) -> Callable[..., list[tuple[float, float]]]:
        path = self._history.path

        def past(
            metric: str, subject: str, hours: float, points: int = 96
        ) -> list[tuple[float, float]]:
            # Called from the check's own thread, so on a connection of its own. A disk too
            # full to open it on is no reason to lose the reading that says so.
            try:
                with closing(History(path)) as history:
                    since = time.time() - hours * 3600
                    return history.series(metric_name(check, metric, subject), since, points)
            except (OSError, sqlite3.Error):
                return []

        return past

    def _usual(self, check: str) -> Callable[[str, str], float | None]:
        path = self._history.path

        def usual(metric: str, subject: str) -> float | None:
            mine = settings.usual(settings.of(self._settings, check), metric)
            if mine is not None:
                return mine  # set by hand: learning never moves it
            try:
                with closing(History(path)) as history:
                    return history.normal(metric_name(check, metric, subject), time.time()).get(
                        "median"
                    )
            except (OSError, sqlite3.Error):
                return None

        return usual

    def _take(
        self, watch: Watch, began: float, answer: list[Reading] | BaseException, now: float,
        at: float,
    ) -> None:  # fmt: skip
        name = watch.check.id
        watch.started = None
        if not watch.on or self._watches.get(name) is not watch:
            return  # switched off, or taken out of the file, while it was reading
        if isinstance(answer, BaseException):
            watch.error = said(answer)
            self._complain(name, now, "check %s failed: %s", name, watch.error)
            return
        rules = watch.check.rules
        judged = any(rule.metric in reading.values for rule in rules for reading in answer)
        if not answer or (rules and not judged and not watch.check.learns):
            # Also when only numbers no line is held for came back: "fine" would be a guess.
            watch.error = "not available on this computer"
            # A check that answers without the figure ends its alert in time, as below. One with
            # nothing at all to say could not ask, and the problem may well stand.
            for rule in rules if answer else ():
                for (metric, _), latch in watch.latches.items():
                    if metric == rule.metric:
                        latch.update(rule, {}, {}, began)
            return
        entry = settings.of(self._settings, name)
        watch.error, watch.at, watch.readings = "", at, answer
        for rule in watch.check.rules:
            lines = self._lines(entry, rule)
            for reading in answer:
                latch = watch.latches.setdefault((rule.metric, reading.subject), Latch())
                latch.update(rule, lines, reading.values, began)
        here = {reading.subject for reading in answer}
        for key in [key for key in watch.latches if key[1] not in here]:
            del watch.latches[key]  # the disk or service is gone, and its alert with it
        for reading in answer:
            for metric, value in reading.values.items():
                if reading.fresh and watch.check.metrics[metric].keep:
                    key = metric_name(name, metric, reading.subject)
                    total, count, high = self._sums.get(key, (0.0, 0, value))
                    self._sums[key] = (total + value, count + 1, max(high, value))

    @staticmethod
    def _lines(entry: Mapping[str, Any], rule: Rule) -> dict[int, float | None]:
        return {
            WARN: settings.line(entry, rule.metric, "warn", rule.warn, rule.person_sets),
            CRITICAL: settings.line(entry, rule.metric, "critical", rule.critical),
        }

    # -- alerts ------------------------------------------------------------------------------

    def _judge(self, at: float) -> bool:
        """Opens, updates and resolves alerts from where the rules stand. True when one
        opened, resolved or changed level."""
        standing: dict[str, tuple[Watch, str, list[tuple[int, Rule]]]] = {}
        for watch in self._watches.values():
            for rule in watch.check.rules:
                for (metric, subject), latch in watch.latches.items():
                    if metric == rule.metric and latch.level:
                        key = watch.alert_key(rule, subject)
                        standing.setdefault(key, (watch, subject, []))[2].append(
                            (latch.level, rule)
                        )
        changed = False
        for key in [key for key in self._alerts if key not in standing]:
            alert = self._alerts.pop(key)
            alert["resolved_at"] = at
            if key in self._notices:
                self._notices[key] = (*self._notices[key][:2], at)
            self._closing.append(alert)
            changed = True
        for key, (watch, subject, fired) in standing.items():
            fired.sort(key=lambda pair: -pair[0])
            level, top = fired[0]
            alert = self._alerts.get(key)
            if alert is None:
                last = self._notices.get(key, (None, 0, None))
                if last[2] is not None and at - last[2] >= AGAIN_S:
                    last = (None, 0, None)
                alert = self._alerts[key] = {
                    "id": None, "key": key, "check": watch.check.id, "subject": subject,
                    "level": 0, "opened_at": at, "critical_at": None, "resolved_at": None,
                    "notified_at": last[0], "notified_level": last[1], "text": "",
                }  # fmt: skip
            text = _words(watch, subject, fired) or alert["text"] or top.title
            if level != alert["level"]:
                changed = True
                if level == CRITICAL:
                    alert["critical_at"] = at
            if (level, text) != (alert["level"], alert["text"]):
                self._dirty.add(key)
            alert.update(
                level=level, title=top.title, text=text, remind_s=top.remind_s,
                rules={rule.metric: at_level for at_level, rule in fired},
            )  # fmt: skip
        return changed

    def _tell(self, at: float) -> None:
        if not self._alerts or self._notify is None:
            return
        try:
            acts = self._history.acts()
        except sqlite3.Error:
            acts = {}  # better one notice too many than a full disk nobody hears about
        due: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
        for key, alert in self._alerts.items():
            if quiet(acts.get(key), alert["level"], at) or at < self._retry.get(key, 0):
                continue
            last, level = alert["notified_at"], alert["notified_level"]
            if last is not None and alert["level"] <= level and at - last < alert["remind_s"]:
                continue
            due.setdefault((alert["check"], alert["title"], alert["level"]), []).append(alert)
        for alike in due.values():
            if len(alike) <= AT_ONCE:
                for alert in alike:
                    self._send(alert, [alert], at)
                continue
            more = f"And {len(alike) - 1} more like it: see the Desktop senses panel."
            text = alike[0]["text"].strip()
            text += "" if text.endswith(".") else "."
            self._send({**alike[0], "text": f"{text} {more}"}, alike, at)

    def _send(self, notice: dict[str, Any], alerts: list[dict[str, Any]], at: float) -> None:
        try:
            sent = self._notify is not None and self._notify(notice)
        except Exception:  # noqa: BLE001 - the checks outlive a broken notice
            log.exception("notice for %s failed", notice["key"])
            sent = False
        for alert in alerts:
            key = alert["key"]
            if not sent:
                self._retry[key] = at + RETRY_S
                continue
            alert["notified_at"], alert["notified_level"] = at, alert["level"]
            self._notices[key] = (at, alert["level"], None)
            self._dirty.add(key)

    # -- what is written ---------------------------------------------------------------------

    def _keep(self, now: float, at: float, changed: bool) -> None:
        minute = int(at) // 60
        if self._minute is not None and minute != self._minute and self._sums:
            sums, self._sums = self._sums, {}
            values = {key: (total / n, high) for key, (total, n, high) in sums.items()}
            before = self._minute * 60
            self._write(lambda: self._history.add_minute(before, values))
        self._minute = minute
        if changed or now - self._saved >= SAVE_S:
            self._saved = now
            # What could not be written is tried again. The ended ones go first: one that is
            # back opens a row of its own, and a key has one open row at a time.
            self._closing = [alert for alert in self._closing if not self._save_alert(alert)]
            self._dirty = {
                key for key in self._dirty & self._alerts.keys()
                if not self._save_alert(self._alerts[key])
            }  # fmt: skip
            watches = enumerate(self._watches.values())
            docs = {watch.check.id: self._doc(watch, order) for order, watch in watches}
            self._write(lambda: self._history.save_checks(at, docs))

    def _save_alert(self, alert: dict[str, Any]) -> bool:
        return self._write(lambda: self._history.save_alert(alert))

    def _write(self, write: Callable[[], None]) -> bool:
        try:
            write()
            return True
        except sqlite3.Error as exc:
            self._complain("history", time.monotonic(), "health history not written: %s", exc)
            return False

    def _complain(self, about: str, now: float, message: str, *args: object) -> None:
        """Once an hour per subject: a check that breaks every 5 s is one line, not 17,000."""
        if now - self._complaints.get(about, float("-inf")) >= 3600:
            self._complaints[about] = now
            log.warning(message, *args)

    def _doc(self, watch: Watch, order: int) -> dict[str, Any]:
        check = watch.check
        entry = settings.of(self._settings, check.id)
        level = max((latch.level for latch in watch.latches.values()), default=0)
        if not watch.on:
            state = "off"
        elif watch.error:
            state = "unavailable"
        elif watch.at is None:
            state = "waiting"
        else:
            state = {0: "ok", WARN: "warn", CRITICAL: "critical"}[level]
        return {
            "id": check.id, "title": check.title, "about": check.about, "order": order,
            "on": watch.on, "state": state, "error": watch.error, "at": watch.at,
            "interval_s": check.interval_s, "blames": check.blames, "tell": settings.tell(entry),
            "own": watch.entry,
            "picks": check.picks,
            "metrics": {
                name: {"label": m.label, "unit": m.unit, "keep": m.keep, "daily": m.daily}
                for name, m in check.metrics.items()
            },
            "readings": [
                {"subject": r.subject, "values": {k: round(v, 2) for k, v in r.values.items()}}
                for r in watch.readings
            ],
            "rules": [
                {
                    "metric": rule.metric, "title": rule.title, "below": rule.below,
                    "hold_s": rule.hold_s, "person_sets": rule.person_sets, "usual": rule.usual,
                    "usual_of": rule.usual_of,
                    "usual_set": settings.usual(entry, rule.usual_of) if rule.usual_of else None,
                    "also": [rule.also[0], _second_shown(rule, watch)] if rule.also else None,
                    "sooner": rule.sooner,
                    "warn": lines[WARN], "critical": lines[CRITICAL],
                    "default": {"warn": rule.warn, "critical": rule.critical},
                }
                for rule in check.rules
                for lines in [self._lines(entry, rule)]
            ],
        }  # fmt: skip


def _second(rule: Rule, values: Mapping[str, float]) -> float | None:
    """The line of `also`: the number itself, or what the figure it names is now."""
    line = rule.also[1] if rule.also else None
    return values.get(line) if isinstance(line, str) else line


def _second_shown(rule: Rule, watch: Watch) -> float | None:
    """That line for the panel, which draws one row for all the subjects."""
    lines = (_second(rule, reading.values) for reading in watch.readings or [Reading({})])
    return next((round(line, 2) for line in lines if line is not None), None)


def _sound(check: Check, answer: Iterable[Reading]) -> list[Reading]:
    """The answer, once everything in it can be judged and kept: what a check gets wrong has
    to end as its own error, not as the runner's."""
    sound = []
    for reading in answer:
        facts = dict(reading.facts)
        for text in (reading.subject, *facts, *facts.values()):
            if not isinstance(text, str):
                raise ValueError(f"{text!r} is no name")
            text.encode()  # half a character cannot be written down
        for metric, value in reading.values.items():
            if metric not in check.metrics:
                raise ValueError(f"it answered with {metric!r}, which is none of its figures")
            if not isinstance(value, (int, float)) or not abs(value) <= LARGEST:
                raise ValueError(f"{metric!r} is no number")
        sound.append(replace(reading, values=dict(reading.values), facts=facts))
    return sound


def _words(watch: Watch, subject: str, fired: list[tuple[int, Rule]]) -> str:
    """Each rule's own sentence with the numbers as they are now, worst first."""
    values = next(({**r.facts, **r.values} for r in watch.readings if r.subject == subject), {})
    said = []
    for _, rule in fired:
        try:
            said.append(rule.text.format(subject=subject, **values))
        except Exception:  # noqa: BLE001, S112
            continue  # a number in it is missing this time, or an addon's sentence is wrong
    return "; ".join(said)


def quiet(act: Mapping[str, Any] | None, level: int, at: float) -> bool:
    """Whether the person already said not to be told: snoozed, or expected. Either holds up
    to the level it was said at, so a warning waved away still speaks up once critical."""
    return bool(act) and level <= act["level"] and (act["until"] is None or at < act["until"])


# -- what the door serves ----------------------------------------------------------------------


def view(history: History, settings_file: Path, at: float | None = None) -> dict[str, Any]:
    """Everything the panel shows, off the history file: the runner is another process."""
    at = time.time() if at is None else at
    written, checks = history.checks()
    try:
        _as_set(checks, settings.load(settings_file))
        problem = ""
    except settings.SettingsError as exc:
        problem = str(exc)
    for check in checks:
        check.pop("own", None)  # the runner's: a command can hold what the panel has no need of
        mine = {r["usual_of"]: r["usual_set"] for r in check["rules"] if r.get("usual_set")}
        for reading in check["readings"]:
            reading["lines"] = {}
            for metric in reading["values"]:
                if check["metrics"][metric]["keep"]:
                    name = metric_name(check["id"], metric, reading["subject"])
                    normal = history.normal(name, at)
                    if metric in mine:  # the band shows what the person set, as the line uses it
                        normal = {
                            "learning": False, "days": normal["days"], "median": mine[metric],
                            "spread": LEAST_SPREAD * mine[metric], "set": True,
                        }  # fmt: skip
                    reading["lines"][metric] = {
                        "day": _thin(history.series(name, at - DAY_S)),
                        "normal": normal,
                    }
                    if check["metrics"][metric].get("daily"):
                        days = history.days(name, at - DAYS_SHOWN * DAY_S)
                        reading["lines"][metric]["days"] = [[d, round(v, 2)] for d, v in days]
    acts = history.acts()
    alerts = history.alerts()
    for alert in alerts:
        act = acts.get(alert["key"])
        silent = alert["resolved_at"] is None and quiet(act, alert["level"], at)
        alert["state"] = (
            "resolved" if alert["resolved_at"] is not None
            else "open" if not silent
            else "expected" if act["until"] is None else "snoozed"
        )  # fmt: skip
        alert["until"] = act["until"] if silent else None
    return {
        "running": written is not None and at - written < STALE_S,
        "at": written,
        "settings_error": problem,
        "checks": checks,
        "alerts": alerts,
    }


def _as_set(checks: list[dict[str, Any]], data: Mapping[str, Any]) -> None:
    """The switches and limits as the file has them now. The runner writes its own list some
    seconds later, and a change answered with the old list would look refused."""
    for check in checks:
        entry = settings.of(data, check["id"])
        on = settings.switched(data, check["id"], check["on"])
        if on != check["on"]:
            check.update(on=on, state="waiting" if on else "off", error="", readings=[])
        check["tell"] = settings.tell(entry)
        for reading in check["readings"] if check.get("picks") else ():
            if "on" in reading["values"]:
                was = bool(reading["values"]["on"])
                on = settings.picked(data, check["id"], reading["subject"], was)
                reading["values"]["on"] = float(on)
        for rule in check["rules"]:
            for level, default in rule["default"].items():
                rule[level] = settings.line(
                    entry, rule["metric"], level, default, rule.get("person_sets", False)
                )
            if rule.get("usual_of"):
                rule["usual_set"] = settings.usual(entry, rule["usual_of"])


def _thin(series: list[tuple[float, float]]) -> list[tuple[int, float]]:
    """A day of minutes as the mean of each ten, which is all a small line can show. A gap
    stays a gap."""
    tens: dict[int, list[float]] = {}
    for moment, value in series:
        tens.setdefault(int(moment) // 600 * 600, []).append(value)
    return [(moment, round(sum(some) / len(some), 2)) for moment, some in tens.items()]


def act(history: History, asked: Any, at: float | None = None) -> None:
    """What the person said of one open alert: `snooze` for some hours, `expected`, or `undo`."""
    at = time.time() if at is None else at
    if not isinstance(asked, dict) or set(asked) - {"key", "action", "hours"}:
        raise settings.InvalidChange("send a `key`, an `action`, and `hours` for a snooze")
    alerts = {alert["key"]: alert for alert in history.alerts(open_only=True, limit=10_000)}
    alert = alerts.get(asked.get("key"))
    if alert is None:
        raise settings.InvalidChange("no such open alert")
    action, hours = asked.get("action"), asked.get("hours", 24)
    if action == "undo":
        history.act(alert["key"], 0)
    elif action == "expected":
        history.act(alert["key"], alert["level"])
    elif action == "snooze":
        if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours <= 720:
            raise settings.InvalidChange("`hours` is a number from 0 to 720")
        history.act(alert["key"], alert["level"], at + hours * 3600)
    else:
        raise settings.InvalidChange("`action` is snooze, expected or undo")
