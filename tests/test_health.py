"""The runner and its alerts: raise, hold, clear, remind, survive a restart; then the door."""

import itertools
import json
import threading
import time
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest
from test_ingest import post, running

from senses import health, settings
from senses.checks import CRITICAL, WARN, Check, Metric, Reading, Rule, _judgeable
from senses.config import Config
from senses.health import Runner, view
from senses.history import DAY_S, History

AT = 1_800_000_000.0  # a wall time; the runner's own clock starts at 0


class Space(Check):
    id, title, about = "space", "Space", "Free space."
    interval_s = 10
    metrics = {"free": Metric("Free", "%"), "other": Metric("Other", keep=False)}
    rules = (
        Rule("free", "Nearly full", "{free:.0f}% left on {subject}", warn=10, critical=5,
             below=True, margin=2, remind_s=3600),
    )  # fmt: skip

    def __init__(self):
        self.now = {"/": {"free": 50.0}}

    def read(self, ctx):
        if isinstance(self.now, BaseException):
            raise self.now
        return [Reading(dict(values), subject) for subject, values in self.now.items()]


class Box:
    """A runner on a fake clock, with its notices."""

    def __init__(self, tmp_path, *checks, start=lambda job: job()):
        self.path, self.file = tmp_path / "health.db", tmp_path / "senses.json"
        self.checks, self.start = checks, start
        self.sent, self.works, self.clock = [], True, 0.0
        self.boot()

    def boot(self):
        self.history = History(self.path)
        self.runner = Runner(self.checks, self.history, self.file, notify=self.notify,
                             start=self.start)  # fmt: skip

    def notify(self, alert):
        if self.works:
            self.sent.append((alert["key"], alert["level"], alert["text"]))
        return self.works

    def tick(self, seconds=10.0):
        self.clock += seconds
        self.runner.tick({}, now=self.clock, at=AT + self.clock)

    def view(self):
        return view(self.history, self.file, AT + self.clock)

    def open(self):
        return [alert["key"] for alert in self.view()["alerts"] if alert["state"] == "open"]

    def states(self):
        return {check["id"]: check["state"] for check in self.view()["checks"]}


@pytest.fixture
def space():
    return Space()


@pytest.fixture
def box(tmp_path, space):
    return Box(tmp_path, space)


def test_an_alert_opens_worsens_and_resolves_without_flapping(box, space):
    for free, level in [(50, 0), (10, WARN), (11, WARN), (12, WARN), (5, CRITICAL), (6, CRITICAL),
                        (8, WARN), (12.1, 0), (11, 0)]:  # fmt: skip
        space.now = {"/": {"free": free}}
        box.tick()
        (alert, *rest) = box.history.alerts(open_only=True) or [{"level": 0}]
        assert (alert["level"], rest) == (level, []), free

    assert box.sent == [("space:/", WARN, "10% left on /"), ("space:/", CRITICAL, "5% left on /")]
    (alert,) = box.view()["alerts"]
    assert alert["state"] == "resolved"
    assert box.states() == {"space": "ok"}


@pytest.mark.parametrize(
    ("raised", "shown"),
    [
        (RuntimeError("not measured while offline"), "not measured while offline"),
        (ValueError(), "ValueError"),
        (KeyError("eth0"), "KeyError: 'eth0'"),
    ],
)
def test_a_sentence_a_check_raises_is_shown_as_it_is(box, space, raised, shown):
    space.now = raised
    box.tick()
    assert box.view()["checks"][0]["error"] == shown


def test_a_check_that_tries_to_exit_is_shown_and_asked_again(box, space):
    working, space.now = space.now, SystemExit(3)
    box.tick()
    assert box.view()["checks"][0]["error"] == "SystemExit: 3"
    space.now = working
    box.tick(20)
    assert box.states() == {"space": "ok"}


def test_a_rule_waits_its_hold_and_a_short_dip_under_the_line_does_not_restart_it(tmp_path):
    space = Space()
    space.rules = (replace(space.rules[0], hold_s=60),)
    box = Box(tmp_path, space)
    for free in (9, 11, 9, 9, 11, 9):  # 11 is inside the margin
        space.now = {"/": {"free": free}}
        box.tick()
    assert box.sent == []
    box.tick()
    assert len(box.sent) == 1


def test_two_numbers_together(tmp_path):
    space = Space()
    space.rules = (replace(space.rules[0], also=("other", 100)),)
    box = Box(tmp_path, space)
    for other, count in [(500, 0), (None, 0), (100, 1), (105, 1), (111, 1)]:
        space.now = {"/": {"free": 8} | ({} if other is None else {"other": other})}
        box.tick()
        assert len(box.sent) == count, other
    assert box.history.alerts(open_only=True) == []


def test_a_persisting_alert_reminds_and_a_returning_one_does_not_nag(box, space):
    space.now = {"/": {"free": 8}}
    box.tick()
    box.tick(1800)
    assert len(box.sent) == 1
    for free in (50, 8):  # gone and back within the hour
        space.now = {"/": {"free": free}}
        box.tick()
    assert len(box.sent) == 1
    box.tick(1800)
    assert len(box.sent) == 2


def test_an_alert_back_after_an_hour_of_quiet_is_a_new_one_and_says_so(box, space):
    """A second program closed to free memory, three hours after the first, was never told."""
    space.rules = (replace(space.rules[0], remind_s=86400),)
    for restart in (False, True):
        before = len(box.sent)
        space.now = {"/": {"free": 8}}
        box.tick()
        space.now = {"/": {"free": 50}}
        box.tick()
        if restart:
            box.history.close()
            box.boot()
        box.tick(3600)
        space.now = {"/": {"free": 8}}
        box.tick()
        space.now = {"/": {"free": 50}}
        box.tick()
        assert len(box.sent) == before + 2, restart
        box.tick(3600)


def test_a_notice_that_could_not_go_out_is_tried_again(box, space):
    space.now, box.works = {"/": {"free": 8}}, False
    box.tick()
    box.works = True
    box.tick()
    assert box.sent == []
    box.tick(60)
    assert len(box.sent) == 1


def test_a_restart_keeps_the_alert_its_hold_and_its_notice(tmp_path, space):
    space.rules = (replace(space.rules[0], hold_s=60),)
    box = Box(tmp_path, space)
    space.now = {"/": {"free": 9}}
    box.tick()
    box.tick(60)
    (before,) = box.history.alerts(open_only=True)
    box.history.close()

    space.now = {"/": {"free": 11}}  # inside the margin: still standing, not raised anew
    box.boot()
    box.tick()

    (after,) = box.history.alerts(open_only=True)
    assert (after["id"], after["opened_at"]) == (before["id"], before["opened_at"])
    assert len(box.history.alerts()) == len(box.sent) == 1


def test_each_subject_has_its_own_alert_and_one_that_is_gone_resolves(box, space):
    space.now = {"/": {"free": 8}, "/home": {"free": 4}}
    box.tick()
    assert {key for key, *_ in box.sent} == {"space:/", "space:/home"}
    space.now = {"/": {"free": 8}}
    box.tick()
    assert [a["key"] for a in box.history.alerts(open_only=True)] == ["space:/"]


def test_a_missing_number_or_a_failed_read_changes_nothing(box, space):
    space.now = {"/": {"free": 8}}
    box.tick()
    for broken in ({"/": {"other": 1}}, {}, OSError("gone")):
        space.now = broken
        box.tick()
        assert len(box.history.alerts(open_only=True)) == 1
    box.tick(20)
    (check,) = box.view()["checks"]
    assert (check["state"], check["error"]) == ("unavailable", "OSError: gone")


OTHER = Rule("other", "Other is high", "{other:.0f}", warn=100)


def test_an_alert_ends_once_its_figure_has_been_gone_for_minutes(box, space):
    """The Wi-Fi signal after the cable went in, the heat of a card that fell asleep: the check
    answers, and will not give that figure again."""
    space.rules = (*space.rules, OTHER)
    space.now = {"/": {"free": 4}}
    box.tick()
    space.now = {"/": {"other": 1}}
    for _ in range(30):
        box.tick()
    assert len(box.history.alerts(open_only=True)) == 1
    box.tick()
    assert box.history.alerts(open_only=True) == []
    assert len(box.sent) == 1


def test_a_wait_does_not_run_on_while_the_figure_is_gone(tmp_path, space):
    space.rules = (replace(space.rules[0], hold_s=60), OTHER)
    box = Box(tmp_path, space)
    space.now = {"/": {"free": 4}}
    box.tick()
    space.now = {"/": {"other": 1}}
    for _ in range(6):
        box.tick()
    space.now = {"/": {"free": 4}}
    box.tick()
    assert box.sent == []
    box.tick(60)
    assert len(box.sent) == 1


def test_a_check_that_hangs_is_shown_and_delays_nobody(tmp_path, space):
    hung, reads = threading.Event(), []

    class Stuck(Space):
        id, timeout_s = "stuck", 20

        def read(self, ctx):
            reads.append(ctx.now)
            hung.wait(10)
            return [Reading({"free": 50})]

    box = Box(tmp_path, Stuck(), space, start=health._thread)
    space.now = {"/": {"free": 8}}
    deadline = time.monotonic() + 5
    while (len(box.sent) < 1 or box.clock < 60) and time.monotonic() < deadline:
        box.tick()
        time.sleep(0.01)
    hung.set()

    assert len(box.sent) == 1
    assert box.states() == {"stuck": "unavailable", "space": "warn"}
    assert len(reads) == 1  # never a second read behind the first


def test_switching_a_check_off_resolves_its_alert_and_stops_reading(box, space):
    space.now = {"/": {"free": 8}}
    box.tick()
    box.file.write_text('{"checks": {"space": {"on": false}}}')
    box.tick()
    assert box.history.alerts(open_only=True) == []
    assert box.states() == {"space": "off"}


def test_a_torn_settings_file_is_reported_and_the_last_good_one_stays_in_force(box, space):
    box.file.write_text('{"checks": {"space": {"limits": {"free": {"warn": 40}}}}}')
    space.now = {"/": {"free": 30}}
    box.tick()
    assert len(box.sent) == 1
    box.file.write_text('{"checks": {"sp')
    box.tick()
    assert len(box.history.alerts(open_only=True)) == 1
    assert "not valid JSON" in box.view()["settings_error"]


def test_a_restart_beside_a_torn_settings_file_keeps_what_the_person_set(tmp_path, space):
    """The shipped defaults came back: a check switched off was on again."""

    class Other(Space):
        id = "other"

    box = Box(tmp_path, space, Other())
    box.file.write_text(json.dumps({"checks": {
        "space": {"tell": True, "limits": {"free": {"warn": 40}}}, "other": {"on": False},
    }}))  # fmt: skip
    space.now = {"/": {"free": 50}}
    box.tick()
    box.history.close()
    box.file.write_text('{"checks": {"sp')
    box.boot()
    space.now = {"/": {"free": 30}}
    box.tick(20)
    assert box.states() == {"space": "warn", "other": "off"}
    assert box.view()["checks"][0]["tell"] is True
    box.file.unlink()  # no file is a person who set nothing
    box.tick(20)
    assert box.states()["other"] == "ok"


def test_an_alert_whose_end_could_not_be_written_is_closed_later_and_can_come_back(
    box, space, monkeypatch
):
    import sqlite3

    def locked(*_):
        raise sqlite3.OperationalError("database is locked")

    space.now = {"/": {"free": 8}}
    box.tick()
    space.now = {"/": {"free": 50}}
    with monkeypatch.context() as broken:
        broken.setattr(box.history, "save_alert", locked)
        box.tick()
        space.now = {"/": {"free": 4}}
        box.tick()
    box.tick(20)
    assert [(a["state"], a["level"]) for a in box.view()["alerts"]] == [
        ("open", CRITICAL), ("resolved", WARN),
    ]  # fmt: skip


def test_numbers_with_no_line_among_them_are_not_a_check_that_is_fine(box, space):
    """Heat on a computer with no sensor still reads the load, and said "fine" for it."""
    space.now = {"/": {"other": 3.0}}
    box.tick()
    (check,) = box.view()["checks"]
    assert (check["state"], check["error"]) == (
        "unavailable", "not available on this computer",
    )  # fmt: skip


def test_an_alert_ends_also_when_only_numbers_without_a_line_still_come(box, space):
    """The sensor behind an open heat alert went, and the load still came: it stood for good."""
    space.now = {"/": {"free": 4}}
    box.tick()
    assert box.view()["alerts"][0]["state"] == "open"
    space.now = {"/": {"other": 3.0}}
    for _ in range(3):
        box.tick()
    assert box.view()["alerts"][0]["state"] == "open"
    for _ in range(40):
        box.tick()
    assert box.view()["alerts"][0]["state"] == "resolved"


def test_an_alert_stands_while_the_check_cannot_ask(box, space):
    """systemctl that does not answer says nothing about the service that was down."""
    space.now = {"/": {"free": 4}}
    box.tick()
    space.now = {}
    for _ in range(60):
        box.tick()
    assert [alert["state"] for alert in box.view()["alerts"]] == ["open"]


def test_the_history_is_for_its_owner_alone(tmp_path):
    before = History(tmp_path / "health.db")  # an earlier version's, killed while it was open
    before.act("disk", 1)
    for file in tmp_path.glob("health.db*"):
        file.chmod(0o644)
    history = History(tmp_path / "health.db")
    history.act("disk", 1)
    files = list(tmp_path.glob("health.db*"))
    assert len(files) == 3
    assert {file.stat().st_mode & 0o777 for file in files} == {0o600}


def test_a_check_still_reads_when_the_history_cannot_be_opened(box, monkeypatch):
    import sqlite3

    def full(*_):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(health, "History", full)
    assert box.runner._past("space")("free", "/", 72) == []


def test_the_alert_is_raised_even_when_the_history_cannot_be_written(box, space, monkeypatch):
    import sqlite3

    def full(*_):
        raise sqlite3.OperationalError("database or disk is full")

    for name in ("save_alert", "save_checks", "add_minute", "acts"):
        monkeypatch.setattr(box.history, name, full)
    space.now = {"/": {"free": 1}}
    for _ in range(8):
        box.tick()
    assert box.sent == [("space:/", CRITICAL, "1% left on /")]


# -- what the person says of an alert ------------------------------------------------------------


def test_expected_silences_a_warning_and_not_the_critical_after_it(box, space):
    space.now = {"/": {"free": 8}}
    box.tick()
    health.act(box.history, {"key": "space:/", "action": "expected"}, AT + box.clock)
    box.tick(7200)
    assert (len(box.sent), box.view()["alerts"][0]["state"]) == (1, "expected")
    space.now = {"/": {"free": 4}}
    box.tick()
    assert (len(box.sent), box.view()["alerts"][0]["state"]) == (2, "open")


def test_a_snooze_ends_and_can_be_taken_back(box, space):
    space.now = {"/": {"free": 8}}
    box.tick()
    health.act(box.history, {"key": "space:/", "action": "snooze", "hours": 2}, AT + box.clock)
    box.tick(3700)
    assert (len(box.sent), box.view()["alerts"][0]["state"]) == (1, "snoozed")
    box.tick(3600)
    assert len(box.sent) == 2
    health.act(box.history, {"key": "space:/", "action": "snooze", "hours": 2}, AT + box.clock)
    health.act(box.history, {"key": "space:/", "action": "undo"}, AT + box.clock)
    assert box.view()["alerts"][0]["state"] == "open"


@pytest.mark.parametrize(
    "asked",
    [None, {}, {"key": "nope", "action": "undo"}, {"key": "space:/", "action": "delete"},
     {"key": "space:/", "action": "snooze", "hours": 0},
     {"key": "space:/", "action": "snooze", "hours": True},
     {"key": "space:/", "action": "undo", "more": 1}],
)  # fmt: skip
def test_a_request_about_an_alert_that_makes_no_sense_is_refused(box, space, asked):
    space.now = {"/": {"free": 8}}
    box.tick()
    with pytest.raises(settings.InvalidChange):
        health.act(box.history, asked)


# -- history and normal --------------------------------------------------------------------------


def test_minutes_become_hours_and_old_ones_go(tmp_path):
    with closing(History(tmp_path / "h.db")) as history:
        start = int(AT) // 3600 * 3600
        for minute in range(60):
            history.add_minute(start + minute * 60, {"m": (minute, minute + 1)})
        rows = "SELECT at, mean, high FROM hours"
        assert history._db.execute(rows).fetchall() == []
        history.add_minute(start + 3600, {"m": (0, 0)})
        assert [tuple(r) for r in history._db.execute(rows)] == [(start, 29.5, 60)]

        history.add_minute(start + 20 * DAY_S, {"m": (5, 5)})
        assert history._db.execute("SELECT count(*) FROM minutes").fetchone()[0] == 1
        assert history._db.execute("SELECT count(*) FROM hours").fetchone()[0] == 2


def test_a_total_of_the_day_is_its_highest_value_that_day_the_last_hour_included(tmp_path):
    def local(day, hour, minute=0):
        return time.mktime((2026, 12, day, hour, minute, 0, 0, 0, -1))

    with closing(History(tmp_path / "h.db")) as history:
        # Today's total so far, read each half hour; it starts again at midnight.
        for day in (14, 15):
            for half in range(48):
                at = local(day, half // 2, 30 * (half % 2))
                history.add_minute(at, {"day_gb": (half / 10, half / 10)})
        # The last reading of the 15th, taken just after midnight, lands in the 16th's first minute.
        history.add_minute(local(16, 0), {"day_gb": (4.75, 4.8)})
        history.add_minute(local(16, 0, 30), {"day_gb": (0.6, 0.7)})  # an hour not summed yet
        history._db.execute("INSERT INTO hours VALUES ('day_gb', ?, 9, 2)", (local(1, 12),))
        # A summed hour starting at midnight mixes that stale reading with the new day's traffic.
        for day, hour, high in ((12, 23, 2.0), (13, 0, 5.0), (13, 5, 6.0)):
            history._db.execute(
                "INSERT INTO hours VALUES ('day_gb', ?, 0, ?)", (local(day, hour), high)
            )
        assert history.days("day_gb", local(10, 0)) == [
            (local(12, 0), 2.0), (local(13, 0), 6.0), (local(14, 0), 4.7),
            (local(15, 0), 4.8), (local(16, 0), 0.7)
        ]  # fmt: skip
        assert history.days("other", local(10, 0)) == []


def test_normal_is_this_hour_of_this_kind_of_day_once_a_day_is_in(tmp_path):
    def local(day, hour):
        return time.mktime((2026, 11, day, hour, 0, 0, 0, 0, -1))

    with closing(History(tmp_path / "h.db")) as history:
        # 1 November 2026 is a Sunday. Weekday mornings are busy, weekends and nights are not.
        def fill(days):
            for day in days:
                weekend = time.localtime(local(day, 9)).tm_wday >= 5
                # Every hour but 15, which is never seen.
                hours = {hour: 1 for hour in range(24) if hour != 15}
                for hour, value in {**hours, 9: 10 if weekend else 100 + day}.items():
                    history._db.execute(
                        "INSERT INTO hours VALUES ('net', ?, ?, ?)", (local(day, hour), value, 0)
                    )

        assert history.normal("net", local(16, 9)) == {"learning": True, "days": 0}
        # Nothing is said about what is usual until a full day has passed after the first whole
        # hour: the first one may be partial (the box started at 9:30 on the 2nd).
        history._db.execute("INSERT INTO hours VALUES ('net', ?, 50, 0)", (local(2, 9),))
        # One hour, then the box off for a week: a week's time behind it, not a day's data.
        assert history.normal("net", local(9, 9) + 1800)["learning"] is True
        history._db.execute("INSERT INTO hours VALUES ('net', ?, 50, 0)", (local(9, 9),))
        assert history.normal("net", local(9, 10) + 1800)["learning"] is True
        history._db.execute("DELETE FROM hours WHERE at = ?", (local(9, 9),))
        # Five hours over midnight, or one and four a week later, are not a day's data.
        for at in (local(9, 22), local(9, 23), local(10, 0), local(10, 1), local(10, 2)):
            history._db.execute("INSERT INTO hours VALUES ('late', ?, 50, 0)", (at,))
        assert history.normal("late", local(10, 23) + 1800)["learning"] is True
        for at in (local(2, 9), *(local(9, hour) for hour in range(9, 13))):
            history._db.execute("INSERT INTO hours VALUES ('apart', ?, 50, 0)", (at,))
        assert history.normal("apart", local(9, 12) + 1800)["learning"] is True
        # A check that records once a day (the speed test): five days are enough.
        for day in range(10, 15):
            history._db.execute("INSERT INTO hours VALUES ('speed', ?, 50, 0)", (local(day, 5),))
            known = history.normal("speed", local(day, 5) + 1800)
            assert known.get("median") == (50 if day == 14 else None)
        for hour in range(1, 24):
            history._db.execute(
                "INSERT INTO hours VALUES ('net', ?, 50, 0)", (local(2, 9) + hour * 3600,)
            )
        assert history.normal("net", local(3, 9) + 1800)["learning"] is True
        assert history.normal("net", local(3, 10) + 1800)["median"] == 50
        history._db.execute("DELETE FROM hours")
        # One Monday: its hours are known the next day, and a Saturday's until weekends are in.
        fill([2])  # 23 hours: one more the evening before makes a day's worth
        history._db.execute("INSERT INTO hours VALUES ('net', ?, 1, 0)", (local(1, 22) + 1800,))
        assert history.normal("net", local(3, 9))["median"] == 102
        assert history.normal("net", local(7, 9))["median"] == 102
        assert history.normal("net", local(3, 15)) == {"learning": True, "days": 2}  # never seen
        fill([1, *range(3, 21)])
        weekday = history.normal("net", local(23, 9))
        assert (weekday["learning"], weekday["days"]) == (False, 20)
        assert weekday["median"] == 111
        assert weekday["spread"] == pytest.approx(max(1.4826 * 5, 11.1))
        assert history.normal("net", local(22, 9))["median"] == 10  # a Sunday
        assert history.normal("net", local(23, 3))["median"] == 1


def test_the_view_carries_each_line_and_its_normal(box):
    for _ in range(30):
        box.tick()
    shown = view(box.history, box.file, AT + box.clock)
    (reading,) = shown["checks"][0]["readings"]
    assert reading["values"] == {"free": 50.0}
    assert reading["lines"]["free"]["normal"] == {"learning": True, "days": 0}
    assert shown["running"] is True
    assert view(box.history, box.file, AT + box.clock + 120)["running"] is False


def test_a_daily_figure_also_carries_a_bar_a_day(tmp_path):
    class Today(Check):
        id, title = "today", "Today"
        metrics = {"gb": Metric("Received today", "GB", daily=True), "free": Metric("Free", "%")}

        def read(self, ctx):
            return [Reading({"gb": 1.5, "free": 50.0})]

    box = Box(tmp_path, Today())
    for _ in range(30):
        box.tick()
    shown = view(box.history, box.file, AT + box.clock)
    (reading,) = shown["checks"][0]["readings"]
    assert shown["checks"][0]["metrics"]["gb"]["daily"] is True
    today = time.mktime(time.localtime(AT)[:3] + (0, 0, 0, 0, 0, -1))
    assert reading["lines"]["gb"]["days"] == [[today, 1.5]]
    assert reading["lines"]["gb"]["day"]  # a panel from before draws its line
    assert "days" not in reading["lines"]["free"]


class Allowance(Check):
    """A data allowance: no line anyone could ship, so it is off until the person sets one."""

    id, title = "allowance", "Allowance"
    metrics = {"gb": Metric("Used today", "GB", daily=True)}
    rules = (Rule("gb", "Over today's share", "{gb:.1f} GB used today", person_sets=True),)

    def __init__(self):
        self.gb = 0.5

    def read(self, ctx):
        return [Reading({"gb": self.gb})]


def test_a_line_the_person_sets_is_off_until_set_and_alerts_once_it_is(tmp_path):
    check = Allowance()
    box = Box(tmp_path, check)
    check.gb = 40.0
    box.tick()
    assert box.open() == []
    (rule,) = box.view()["checks"][0]["rules"]
    assert (rule["warn"], rule["default"], rule["person_sets"]) == (
        None, {"warn": None, "critical": None}, True)  # fmt: skip

    docs = box.view()["checks"]
    settings.change(box.file, docs, {"check": "allowance", "limits": {"gb": {"warn": 30}}})
    (rule,) = box.view()["checks"][0]["rules"]  # the panel sees it before the runner's next turn
    assert rule["warn"] == 30
    box.tick(60)  # its next reading
    assert box.open() == ["allowance"]
    assert box.sent == [("allowance", WARN, "40.0 GB used today")]

    with pytest.raises(settings.InvalidChange):  # only the warning is the person's to set
        settings.change(box.file, docs, {"check": "allowance", "limits": {"gb": {"critical": 50}}})
    with pytest.raises(settings.InvalidChange, match="empty the field"):  # zero would alert all day
        settings.change(box.file, docs, {"check": "allowance", "limits": {"gb": {"warn": 0}}})
    settings.change(box.file, docs, {"check": "allowance", "limits": {"gb": None}})
    box.tick(60)
    assert box.open() == []
    # A zero saved by a build before the refusal reads as no limit.
    assert settings.line({"limits": {"gb": {"warn": 0}}}, "gb", "warn", None, True) is None


class Rate(Check):
    """A rate against what is usual for it, which the person may set by hand."""

    id, title, learns = "rate", "Rate", True
    metrics = {
        "mbps": Metric("Receiving", "Mbit/s"),
        "x": Metric("Receiving", "× usual", keep=False),
        "mbps_usual": Metric("Receiving, usual", "Mbit/s", keep=False),
    }
    rules = (Rule("x", "More than usual", "{x:.0f} times", warn=2, usual="mbps_usual",
                  usual_of="mbps"),)  # fmt: skip

    def read(self, ctx):
        values = {"mbps": 40.0}
        if (usual := ctx.usual("mbps", "")) is not None:
            values.update(x=40.0 / usual, mbps_usual=usual)
        return [Reading(values)]


def test_a_usual_set_by_hand_is_used_and_never_learned_over(tmp_path):
    box = Box(tmp_path, Rate())
    box.tick()
    assert box.open() == []  # nothing learned yet: no usual, no line
    docs = box.view()["checks"]
    assert docs[0]["rules"][0]["usual_set"] is None

    settings.change(box.file, docs, {"check": "rate", "usual": {"mbps": 5}})
    shown = box.view()["checks"][0]
    assert shown["rules"][0]["usual_set"] == 5  # in the answer, before the runner's next turn
    box.tick(60)
    shown = box.view()["checks"][0]
    assert shown["readings"][0]["values"]["x"] == 8
    assert shown["readings"][0]["lines"]["mbps"]["normal"]["median"] == 5  # the band, too
    assert box.open() == ["rate"]
    # Learned hours never move it: the history says 40 is usual (the runner asks it at the
    # real time), the line still reads 5.
    with closing(History(box.path)) as history:
        for day, hour in itertools.product(range(1, 4), range(8)):  # a day's worth of hours
            history._db.execute("INSERT INTO hours VALUES ('rate.mbps', ?, 40, 0)",
                                (time.time() - day * DAY_S - hour * 3600,))  # fmt: skip
        history._db.commit()
    box.tick(60)
    assert box.view()["checks"][0]["readings"][0]["values"]["mbps_usual"] == 5

    for wrong in ({"mbps": 0}, {"mbps": -1}, {"mbps": "5"}, {"x": 5}, [5]):
        with pytest.raises(settings.InvalidChange):
            settings.change(box.file, docs, {"check": "rate", "usual": wrong})
    settings.change(box.file, docs, {"check": "rate", "usual": {"mbps": None}})  # learned again
    box.tick(60)
    shown = box.view()["checks"][0]
    assert shown["rules"][0]["usual_set"] is None
    assert shown["readings"][0]["values"]["mbps_usual"] == 40
    assert "usual" not in json.loads(box.file.read_text())["checks"]["rate"]
    # A figure left for a metric no rule learns any more can still be emptied.
    raw = json.loads(box.file.read_text())
    raw["checks"]["rate"]["usual"] = {"gone": 3}
    box.file.write_text(json.dumps(raw))
    settings.change(box.file, docs, {"check": "rate", "usual": {"gone": None}})
    assert "gone" not in json.loads(box.file.read_text())["checks"]["rate"].get("usual", {})


# -- settings ------------------------------------------------------------------------------------

RULES = [{"metric": "free", "below": True, "default": {"warn": 10, "critical": 5}},
         {"metric": "hot", "below": False, "default": {"warn": None, "critical": 95}}]  # fmt: skip
UNITS = {rule["metric"]: {"unit": "%"} for rule in RULES}
DOCS = [
    {"id": "space", "rules": RULES, "metrics": UNITS},
    {"id": "ram", "rules": [], "metrics": {}, "blames": "memory"},
]


def test_a_change_keeps_everything_else_in_the_file(tmp_path):
    file = tmp_path / "real.json"
    link = tmp_path / "senses.json"
    link.symlink_to(file)
    file.write_text('{"own": [{"kind": "command"}], "checks": {"x": {"on": true}}}')

    settings.change(link, DOCS, {"check": "space", "on": False, "limits": {"free": {"warn": 20}}})
    settings.change(link, DOCS, {"check": "space", "limits": {"free": {"critical": 8}}})

    assert link.is_symlink()
    assert json.loads(file.read_text()) == {
        "own": [{"kind": "command"}],
        "checks": {
            "x": {"on": True},
            "space": {"on": False, "limits": {"free": {"warn": 20, "critical": 8}}},
        },
    }
    settings.change(link, DOCS, {"check": "space", "limits": {"free": None}})
    assert json.loads(file.read_text())["checks"]["space"] == {"on": False}


@pytest.mark.parametrize(
    "asked",
    [None, {"check": "nope", "on": True}, {"check": "space", "on": 1},
     {"check": "space", "command": ["rm"]}, {"check": "space", "limits": {"cpu": {"warn": 1}}},
     {"check": "space", "limits": {"hot": {"warn": 1}}},
     {"check": "space", "limits": {"free": {"warn": "9"}}},
     {"check": "space", "limits": {"free": {"warn": float("nan")}}},
     {"check": "space", "limits": {"free": {"warn": -1}}},
     {"check": "space", "limits": {"free": {}}},
     {"check": "space", "limits": {"free": {"warn": 3}}},
     {"check": "space", "tell": True}, {"check": "ram", "tell": "yes"}],
)  # fmt: skip
def test_a_change_the_check_has_no_place_for_is_refused_and_writes_nothing(tmp_path, asked):
    with pytest.raises(settings.InvalidChange):
        settings.change(tmp_path / "senses.json", DOCS, asked)
    assert list(tmp_path.iterdir()) == []


def test_telling_a_session_is_off_until_the_person_switches_it_on(tmp_path, space):
    """Only for a check a session can be the cause of, and never read from a torn value."""
    space.blames = "memory"
    box = Box(tmp_path, space)
    box.tick()
    (doc,) = box.view()["checks"]
    assert (doc["blames"], doc["tell"]) == ("memory", False)

    settings.change(box.file, [doc], {"check": "space", "tell": True})
    assert box.view()["checks"][0]["tell"] is True  # before the runner's next tick
    box.tick(20)
    assert box.view()["checks"][0]["tell"] is True

    box.file.write_text('{"checks": {"space": {"tell": "true"}}}')
    assert box.view()["checks"][0]["tell"] is False


# -- the door ------------------------------------------------------------------------------------

TOKENS = {"gateway": "g", "senses": "n", "surface": "s", "evals": "e"}


@pytest.fixture
def door(tmp_path, queue_path, box, space):
    space.now = {"/": {"free": 8}}
    box.tick()
    config = Config(tokens=TOKENS, port=0, queue_path=str(queue_path),
                    health_path=str(box.path), settings_path=str(box.file))  # fmt: skip
    with running(config) as server:
        yield server


def get(server, token):
    import urllib.error
    import urllib.request

    headers = {"x-pronis-token": token} if token else {}
    request = urllib.request.Request(server.url + "/v1/senses/health", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


SETTINGS, ALERTS = "/v1/senses/health/settings", "/v1/senses/health/alerts"


@pytest.mark.parametrize(("token", "status"), [(None, 401), ("x", 401), ("g", 403), ("e", 403),
                                               ("n", 403), ("s", 200)])  # fmt: skip
def test_only_the_cockpit_reads_or_changes_health(door, box, token, status):
    assert get(door, token)[0] == status
    change = {"check": "space", "on": False}
    assert post(door, change, token=token, path=SETTINGS)[0] == status
    undo = {"key": "space:/", "action": "undo"}
    assert post(door, undo, token=token, path=ALERTS)[0] == status
    assert box.file.exists() is (status == 200)


def test_a_box_still_on_the_shared_token_has_its_panel(box, queue_path):
    config = Config(tokens={"gateway": "g"}, port=0, queue_path=str(queue_path),
                    health_path=str(box.path), settings_path=str(box.file))  # fmt: skip
    with running(config) as server:
        assert get(server, "g")[0] == 200


def test_the_panel_changes_a_limit_and_the_runner_follows(door, box):
    status, shown = post(door, {"check": "space", "limits": {"free": {"warn": 7}}}, "s", SETTINGS)
    assert (status, shown["alerts"][0]["state"]) == (200, "open")
    box.tick(20)
    box.tick(20)
    _, shown = get(door, "s")
    assert shown["alerts"][0]["state"] == "open"  # 8% is inside the margin of 7%
    post(door, {"check": "space", "limits": {"free": {"warn": 5}}}, "s", SETTINGS)
    box.tick(20)
    _, shown = get(door, "s")
    assert shown["checks"][0]["rules"][0]["warn"] == 5
    assert shown["alerts"][0]["state"] == "resolved"


def test_a_change_is_in_its_own_answer_before_the_runner_has_seen_it(door, box):
    """The panel draws its switches from this answer: an old one put the switch back."""
    _, shown = post(door, {"check": "space", "limits": {"free": {"warn": 7}}}, "s", SETTINGS)
    assert shown["checks"][0]["rules"][0]["warn"] == 7
    _, shown = post(door, {"check": "space", "on": False}, "s", SETTINGS)
    (check,) = shown["checks"]
    assert (check["on"], check["state"], check["readings"]) == (False, "off", [])
    box.tick(20)
    _, shown = post(door, {"check": "space", "on": True}, "s", SETTINGS)
    assert (shown["checks"][0]["on"], shown["checks"][0]["state"]) == (True, "waiting")


def test_the_door_says_what_is_wrong(door, box):
    assert post(door, {"check": "space", "on": "yes"}, "s", SETTINGS) == (
        400, {"error": "`on` is true or false"},
    )  # fmt: skip
    box.file.write_text("{")
    status, body = post(door, {"check": "space", "on": True}, "s", SETTINGS)
    assert status == 409 and "not valid JSON" in body["error"]
    assert box.file.read_text() == "{"  # never written over


def test_before_the_first_run_the_panel_hears_that_nothing_runs(tmp_path):
    with closing(History(tmp_path / "new" / "health.db")) as history:
        shown = view(history, Path(tmp_path / "none.json"))
    assert shown == {"running": False, "at": None, "settings_error": "", "checks": [], "alerts": []}


def test_a_day_of_minutes_is_thinned_and_keeps_its_gap():
    day = [(60.0 * m, 10.0 if m < 10 else 20.0) for m in (*range(20), *range(50, 60))]
    assert health._thin(day) == [(0, 10.0), (600, 20.0), (3000, 20.0)]


def test_a_second_line_named_by_a_figure_is_this_computers_own(tmp_path):
    class Sends(Check):
        id, title, about, interval_s = "sends", "Sends", "x", 10
        metrics = {"x": Metric("X"), "rate": Metric("Rate"), "busy": Metric("Busy")}
        rules = (Rule("x", "Much", "{rate:.0f}", warn=2, also=("rate", "busy")),)
        now = {"x": 9, "rate": 5, "busy": 6}

        def read(self, ctx):
            return [Reading(self.now)]

    check = Sends()
    box = Box(tmp_path, check)
    box.tick()
    assert box.open() == []
    assert box.view()["checks"][0]["rules"][0]["also"] == ["rate", 6]  # the panel gets a number
    check.now = {"x": 9, "rate": 6, "busy": 6}
    box.tick()
    assert box.open() == ["sends"]

    class Misnamed(Sends):
        rules = (Rule("x", "Much", "{rate:.0f}", warn=2, also=("rate", "bussy")),)

    with pytest.raises(ValueError, match="bussy"):
        _judgeable(Misnamed())
