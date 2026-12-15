"""Checks another package brings, and what they can use: words of their own in an alert, a switch
per thing they list, and what the person called expected."""

import sys
import time
from contextlib import closing
from dataclasses import fields, replace

import pytest
from test_health import Box
from test_machine import config

from adapters import machine
from senses import checks, settings
from senses.checks import Check, Metric, Reading, Rule, own
from senses.config import Config
from senses.health import act, view
from senses.history import History

MODULE = """
from senses.checks import Check
class Doors(Check):
    id, title, about = "{id}", "Doors", "Who comes in."
    def read(self, ctx): return []
def checks(): return [Doors()]
"""
RULED = MODULE.format(id="x").replace("import Check", "import Check, Rule").replace(
    "    def read", "    rules = (Rule('free', 'T', 'W'),)\n    def read"
)  # fmt: skip


def ruled(rule, more=""):
    return (
        MODULE.format(id="x").replace("import Check", "import Check, Metric, Rule")
        .replace("    def read", f"    metrics = {{'n': Metric('N')}}\n    rules = ({rule},)\n"
                                 f"    {more}\n    def read")
    )  # fmt: skip


@pytest.fixture
def bring(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))

    def write(name, text):
        (tmp_path / f"{name}.py").write_text(text)
        monkeypatch.delitem(sys.modules, name, raising=False)
        return name

    return write


def test_another_packages_checks_come_after_the_core_ones(bring):
    (doors,) = checks.added([bring("doors_a", MODULE.format(id="doors"))])
    assert (doors.id, doors.title) == ("doors", "Doors")


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("raise OSError('no such thing')", "OSError: no such thing"),
        ("x = 1", "AttributeError: module 'doors_b' has no attribute 'checks'"),
        (MODULE.format(id="disk"), "ValueError: there is already a check called disk"),
        (RULED, "ValueError: the check x has a rule for 'free', which is none of its figures"),
        (
            ruled("Rule('n', 'T', 'W', also=('free', 1.0))"),
            "ValueError: the check x has a rule for 'free', which is none of its figures",
        ),
        (
            ruled("Rule('n', 'T', 'W', warn='5')"),
            "ValueError: the check x has '5' where a number belongs",
        ),
        (
            ruled("Rule('n', 'T', 'W', warn=5)", "interval_s = None"),
            "ValueError: the check x has None where a number belongs",
        ),
        ("raise SystemExit(3)", "SystemExit: 3"),
        (
            ruled("Rule('n', 'T', 'W', critical=float('inf'))"),
            "ValueError: the check x has inf where a number belongs",
        ),
        (
            ruled("Rule('n', 'T', 'W', warn=float('nan'))"),
            "ValueError: the check x has nan where a number belongs",
        ),
        (
            ruled("Rule('n', 'T', 'W')", "title = {1}"),
            "ValueError: the check x has {1} where words belong",
        ),
        (
            ruled("Rule('n', 'T', 'W')", "about = b'x'"),
            "ValueError: the check x has b'x' where words belong",
        ),
        (
            ruled("Rule('n', 'T', 'W')", "metrics = {'n': 'N'}"),
            "AttributeError: 'str' object has no attribute 'label'",
        ),
        (
            ruled("Rule('n', 'T', 'W', also=('n',))"),
            "ValueError: not enough values to unpack (expected 2, got 1)",
        ),
        (
            ruled("Rule('n', 'T', 'W', warn=5), Rule('n', 'T', 'W', critical=10)"),
            "ValueError: the check x has two rules about 'n': put `warn` and `critical` in one",
        ),
        (
            ruled("Rule('n', 'T', 'W', warn=5, remind_s=0)"),
            "ValueError: the check x reminds after 0 s, and 60 is the least",
        ),
    ],
)
def test_a_package_that_cannot_be_used_is_shown_with_the_reason_and_stops_no_other(
    bring, text, why
):
    good = bring("doors_c", MODULE.format(id="doors"))
    broken, doors = checks.added([bring("doors_b", text), good])
    assert (broken.id, doors.id) == ("doors_b", "doors")
    with pytest.raises(ValueError, match=".") as said:
        broken.read(None)
    assert str(said.value) == why


class Arrivals(Check):
    id, title, about = "arrivals", "Arrivals", "What is new."
    interval_s = 10
    metrics = {"known": Metric("Seen before", "yes/no", keep=False)}
    rules = (Rule("known", "Something new", "{subject} is new. {owner}", warn=0, below=True),)

    def __init__(self):
        self.expected, self.new = None, {}

    def read(self, ctx):
        self.expected = dict(ctx.expected)
        return [Reading({"known": 1.0})] + [
            Reading({"known": 0.0}, name, facts={"owner": owner})
            for name, owner in self.new.items()
        ]


def test_a_reading_gives_its_alert_words_and_hears_what_was_called_expected(tmp_path):
    check = Arrivals()
    box = Box(tmp_path, check)
    box.tick()
    assert box.sent == [] and check.expected == {}
    check.new = {"backup.service": "No installed package owns it."}
    box.tick()
    assert box.sent == [
        ("arrivals:backup.service", 1, "backup.service is new. No installed package owns it.")
    ]
    act(box.history, {"key": "arrivals:backup.service", "action": "snooze"})
    box.tick()
    assert check.expected == {}
    act(box.history, {"key": "arrivals:backup.service", "action": "expected"})
    box.tick()
    assert list(check.expected) == ["backup.service"]


FIELDS = [
    *(f"Rule(**{{'metric': 'n', 'title': 'T', 'text': 'W', {field.name!r}: {{1}}}})"
      for field in fields(Rule)),
    *(f"Rule('n', 'T', 'W')|metrics = {{'n': Metric(**{{'label': 'N', {field.name!r}: {{1}}}})}}"
      for field in fields(Metric)),
    *(f"Rule('n', 'T', 'W')|{name} = {{1}}"
      for name in Check.__annotations__ if name not in ("metrics", "rules")),
]  # fmt: skip


@pytest.mark.parametrize("written", FIELDS)
def test_no_field_of_a_check_can_hold_what_the_runner_cannot_write(bring, written):
    assert len(FIELDS) > 20
    rule, _, more = written.partition("|")
    (check,) = checks.added([bring("doors_d", ruled(rule, more))])
    assert isinstance(check, own.Broken)


MUTE = """
class Mute(Exception):
    def __str__(self): return self.gone
"""


def test_an_error_that_cannot_say_what_it_is_stops_nothing(bring, tmp_path, monkeypatch):
    (broken,) = checks.added([bring("doors_e", MUTE + "raise Mute")])
    scope = {}
    exec(MUTE, scope)  # noqa: S102
    odd = Arrivals()

    def read(ctx):
        raise scope["Mute"]

    monkeypatch.setattr(odd, "read", read)
    box = Box(tmp_path, broken, odd, Apps())
    box.tick()
    assert box.states() == {"doors_e": "unavailable", "arrivals": "unavailable", "apps": "ok"}


def test_a_whole_number_stays_whole_in_a_sentence(tmp_path, monkeypatch):
    odd = Arrivals()
    odd.rules = (replace(odd.rules[0], text="{known} jobs, {known:d}"),)
    monkeypatch.setattr(odd, "read", lambda ctx: [Reading({"known": 0})])
    box = Box(tmp_path, odd)
    box.tick()
    assert box.sent == [("arrivals", 1, "0 jobs, 0")]


@pytest.mark.parametrize(
    "answer",
    [
        [Reading({"known": 1.0, "unheard": 1.0})],
        [Reading({"known": None})], [Reading({"known": float("nan")})], ["words"],
        [Reading({"known": 1.0}, ["a", "list"])], [Reading({"known": 1.0}, "a\udcff")],
        [Reading({"known": 0.0}, "a", facts=None)], [Reading({"known": 0.0}, "a", facts=["x"])],
        [Reading({"known": 0.0}, "a", facts={"owner": "\udcff"})],
        [Reading({"known": 10**400})], [Reading({"known": float("inf")})],
    ],
)  # fmt: skip
def test_an_answer_that_makes_no_sense_costs_only_its_own_check(tmp_path, monkeypatch, answer):
    odd, fine = Arrivals(), Apps()
    monkeypatch.setattr(odd, "read", lambda ctx: answer)
    box = Box(tmp_path, odd, fine)
    box.tick()
    assert box.states() == {"arrivals": "unavailable", "apps": "ok"}


def test_a_number_too_large_for_the_history_costs_only_its_check(tmp_path, monkeypatch):
    odd, fine = Arrivals(), Apps()
    odd.metrics = {"known": Metric("Seen before")}
    monkeypatch.setattr(odd, "read", lambda ctx: [Reading({"known": 10**300})])
    box = Box(tmp_path, odd, fine)
    for _ in range(8):
        box.tick()
    assert box.states() == {"arrivals": "unavailable", "apps": "ok"}


@pytest.mark.parametrize("text", ["{0} up", "{", "{known:d}", "{known.b}", "{gone}"])
def test_a_sentence_that_cannot_be_filled_in_costs_only_its_words(tmp_path, text):
    odd = Arrivals()
    odd.rules = (replace(odd.rules[0], text=text),)
    odd.new = {"a": ""}
    box = Box(tmp_path, odd, Apps())
    box.tick()
    assert box.sent == [("arrivals:a", 1, "Something new")]
    assert box.states() == {"arrivals": "warn", "apps": "ok"}


def test_many_new_things_at_once_are_one_notice(tmp_path):
    check = Arrivals()
    box = Box(tmp_path, check)
    check.new = dict.fromkeys(("a", "b", "c"), "")
    box.tick()
    assert [text for _, _, text in box.sent] == ["a is new. ", "b is new. ", "c is new. "]
    box.sent.clear()
    check.new |= dict.fromkeys((f"run{n}" for n in range(40)), "")
    box.works = False
    box.tick()
    box.works = True
    box.tick(70)
    assert box.sent == [
        ("arrivals:run0", 1, "run0 is new. And 39 more like it: see the Desktop senses panel.")
    ]
    box.tick(600)
    assert len(box.sent) == 1
    assert len(box.view()["alerts"]) == 43


class Apps(Check):
    id, title, about = "apps", "Apps", "Which apps speak."
    interval_s = 10
    picks = True
    metrics = {"on": Metric("Told", "yes/no", keep=False), "today": Metric("Today", keep=False)}

    def read(self, ctx):
        return [Reading({"today": 3.0}), Reading({"on": 0.0, "today": 2.0}, "Signal")]


def test_one_thing_a_check_lists_is_switched_and_shown_at_once(tmp_path):
    box = Box(tmp_path, Apps())
    box.tick()
    docs = box.history.checks()[1]
    assert docs[0]["picks"] is True
    settings.change(box.file, docs, {"check": "apps", "subject": "Signal", "on": True})
    data = settings.load(box.file)
    assert data == {"checks": {"apps": {"subjects": {"Signal": True}}}}
    assert settings.picked(data, "apps", "Signal", False) is True
    assert settings.picked(data, "apps", "Slack", True) is True
    (shown,) = view(box.history, box.file)["checks"]
    assert [r["values"].get("on") for r in shown["readings"]] == [None, 1.0]
    assert shown["on"] is True


@pytest.mark.parametrize(
    "asked",
    [
        {"check": "apps", "subject": "Nobody", "on": True},
        {"check": "apps", "subject": "", "on": True},
        {"check": "apps", "subject": "Signal", "on": 1},
        {"check": "apps", "subject": "Signal"},
        {"check": "apps", "subject": "Signal", "on": True, "tell": True},
        {"check": "apps", "subject": ["Signal"], "on": True},
        {"check": "arrivals", "subject": "backup.service", "on": True},
    ],
)
def test_only_a_thing_the_check_lists_can_be_switched(tmp_path, asked):
    arrivals = Arrivals()
    arrivals.new = {"backup.service": ""}
    box = Box(tmp_path, Apps(), arrivals)
    box.tick()
    with pytest.raises(settings.InvalidChange):
        settings.change(box.file, box.history.checks()[1], asked)
    assert not box.file.exists()


def test_a_switch_is_read_as_its_default_until_the_file_says_true_or_false():
    data = {"checks": {"windows": {"on": "yes", "subjects": "all"}, "files": {"on": True}}}
    assert settings.switched(data, "windows", False) is False
    assert settings.switched(data, "files", False) is True
    assert settings.switched(data, "other", True) is True
    assert settings.picked(data, "windows", "x", True) is True


def test_the_checks_an_addon_brings_run_with_the_core_ones(tmp_path, monkeypatch):
    """As the composition starts the runner: the module on PYTHONPATH, its name in the variable."""
    (tmp_path / "brought.py").write_text(
        "from senses.checks import Check, Reading, Metric\n"
        "class Doors(Check):\n"
        "    id, title, metrics = 'doors', 'Doors', {'open': Metric('Open')}\n"
        "    def read(self, ctx): return [Reading({'open': 2.0})]\n"
        "def checks(): return [Doors()]\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(machine.checks, "core", lambda: [])
    given = config(tmp_path)
    health = machine.Health(replace(given, checks=("brought", "never_installed")))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        health.tick({})
        with closing(History(given.health_path)) as history:
            docs = {doc["id"]: doc for doc in history.checks()[1]}
        if docs.get("doors", {}).get("readings"):
            break
        time.sleep(0.02)
    assert docs["doors"]["readings"][0]["values"] == {"open": 2.0}
    assert "No module named" in docs["never_installed"]["error"]


def test_the_modules_are_read_from_the_environment(tmp_path):
    (tmp_path / "token").write_text("x")
    (tmp_path / "token").chmod(0o600)
    env = {"PRONIS_TOKEN_FILE": str(tmp_path / "token"), "PRONIS_SENSES_CHECKS": "one two.three"}
    assert Config.from_env(env).checks == ("one", "two.three")
