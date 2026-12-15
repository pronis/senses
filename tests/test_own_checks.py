"""The checks a computer adds for itself in `senses.json`, from the file to the alert."""

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_health import AT, Box, Space

from senses import settings
from senses.checks import CRITICAL, WARN, Context, Reading, own
from senses.history import DAY_S, History

NODE = {
    "id": "node", "title": "My node", "kind": "command", "interval_s": 10,
    "command": [sys.executable, "-c", "print(open('{file}').read())"],
    "metrics": {
        "quality": {"label": "Quality", "unit": "of 3"},
        "drop": {"label": "Below its usual", "drop_of": "quality", "days": 7, "keep": False},
        "up": {"label": "Running", "unit": "yes/no", "keep": False},
    },
    "rules": [
        {"metric": "up", "title": "The node stopped", "text": "It is not running",
         "critical": 0, "below": True},
        {"metric": "quality", "title": "Poor quality", "text": "{quality:.2f} of 3",
         "warn": 1.8, "critical": 0.5, "below": True},
        {"metric": "drop", "title": "Quality fell", "text": "{quality:.2f}, {drop:.2f} lower",
         "warn": 0.3},
    ],
}  # fmt: skip


class Node:
    """A box whose file adds one command check, and what that command prints."""

    def __init__(self, tmp_path):
        self.said = tmp_path / "said"
        entry = json.loads(json.dumps(NODE).replace("{file}", str(self.said)))
        self.entry, self.file = entry, tmp_path / "senses.json"
        self.write(entry)
        self.say(quality=2.3, up=True)
        self.box = Box(tmp_path, Space())

    def write(self, *entries, **rest):
        self.file.write_text(json.dumps({"own": list(entries), **rest}))

    def say(self, **values):
        self.said.write_text(json.dumps(values))

    def check(self):
        return next(check for check in self.box.view()["checks"] if check["id"] == "node")


@pytest.fixture
def node(tmp_path):
    return Node(tmp_path)


def test_a_command_in_the_file_is_read_judged_and_told(node):
    node.box.tick()
    check = node.check()
    assert (check["state"], check["title"]) == ("ok", "My node")
    assert check["readings"][0]["values"] == {"quality": 2.3, "up": 1}

    node.say(quality=1.7, up=True)
    node.box.tick()
    node.say(up=False)  # stopped: it has no quality to tell
    node.box.tick()
    assert node.box.sent == [
        ("node", WARN, "1.70 of 3"), ("node", CRITICAL, "It is not running")
    ]  # fmt: skip


def test_a_drop_below_its_own_usual_needs_three_days_of_it(node):
    node.say(quality=2.0, up=True)
    check = own.make(node.entry)
    now = {"quality": 2.0, "up": 1}
    for days, values in [(2, now), (3, {**now, "drop": 0.5})]:
        before = [(day * 86400, 2.5) for day in range(days + 1)]
        (reading,) = check.read(Context(past=lambda *_, before=before: before))
        assert reading.values == values


def test_the_panel_moves_its_limits_and_switches_it_but_never_its_command(node):
    node.box.tick()
    docs = node.box.history.checks()[1]
    settings.change(node.file, docs, {"check": "node", "limits": {"quality": {"warn": 2.5}}})
    node.box.tick()
    assert node.box.sent == [("node", WARN, "2.30 of 3")]
    settings.change(node.file, docs, {"check": "node", "on": False})
    node.box.tick()
    assert node.check()["state"] == "off"
    assert json.loads(node.file.read_text())["own"] == [node.entry]
    for asked in ({"check": "node", "command": ["id"]}, {"check": "node", "own": []},
                  {"check": "new", "on": True},
                  {"check": "node", "limits": {"up": {"critical": 1}}}):  # fmt: skip
        with pytest.raises(settings.InvalidChange):
            settings.change(node.file, docs, asked)


def test_an_entry_taken_out_ends_its_alert_and_a_changed_one_starts_afresh(node):
    node.say(quality=0.4, up=True)
    node.box.tick()
    assert [alert["key"] for alert in node.box.history.alerts(open_only=True)] == ["node"]
    node.write({**node.entry, "title": "Renamed"})
    node.box.tick(20)
    assert node.check()["title"] == "Renamed"
    assert len(node.box.sent) == 1  # the same trouble
    node.write()
    node.box.tick()
    assert node.box.states() == {"space": "ok"}
    assert node.box.history.alerts(open_only=True) == []


def test_an_alert_stands_through_a_restart_of_the_runner(node):
    node.say(quality=0.4, up=True)
    node.box.tick()
    node.box.boot()
    node.box.tick()
    (alert,) = node.box.history.alerts()
    assert (alert["opened_at"], len(node.box.sent)) == (AT + 10, 1)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"kind": "shell"}, "`kind` is one of unit, container, http, command"),
        ({"kind": ["command"]}, "unhashable"),
        ({"command": "rm -rf /"}, "`command` is a list"),
        ({"command": []}, "`command` is a list"),
        ({"title": ""}, "`title` is missing"),
        ({"interval_s": 1}, "`interval_s` is a number, 5 or more"),
        ({"metrics": {}}, "`metrics` names each figure"),
        ({"rules": [{"title": "t", "text": "t", "warn": 1}]}, "`metric` is missing"),
        ({"kind": "http"}, "`url` is missing"),
        ({"rules": [{"metric": "up", "title": "t", "text": "t", "warn": 1},
                    {"metric": "up", "title": "t", "text": "t", "critical": 2}]}, "two rules"),
        ({"metrics": {"up": {"label": "Up"},
                      "low": {"label": "L", "drop_of": "up", "days": 3}}}, "4 or more"),
        ({"rules": [{"metric": "x", "warn": 1}]}, "'x', which is not under `metrics`"),
        ({"rules": [{"metric": "up", "title": "t", "text": "{no}", "warn": 1}]}, "be filled in"),
        ({"rules": [{"metric": "up", "title": "t", "text": "t"}]}, "needs a `warn` or `critical`"),
        ({"kind": "unit", "unit": "--version"}, "`unit` is not a name"),
        ({"kind": "container", "container": "a b"}, "`container` is not a name"),
        ({"kind": "http", "url": "file:///etc/passwd"}, "starts with http:// or https://"),
    ],
)
def test_an_entry_that_cannot_be_used_says_why_and_stops_nothing_else(node, change, why):
    node.write({**node.entry, **change})
    node.box.tick()
    assert node.box.states() == {"space": "ok", "node": "unavailable"}
    assert why in node.check()["error"]


def test_a_check_and_its_alert_outlive_a_damaged_file_and_a_restart(node):
    node.say(quality=0.4, up=True)
    node.box.tick()
    node.file.write_text('{"own": [')
    node.box.boot()
    node.box.tick(20)
    (alert,) = node.box.history.alerts(open_only=True)
    assert (alert["opened_at"], len(node.box.sent)) == (AT + 10, 1)
    assert node.box.states()["node"] == "critical"
    assert "own" not in node.check()  # what it runs is no business of the panel
    node.write()  # repaired, and the entry is gone
    node.box.tick(20)
    assert node.box.history.alerts(open_only=True) == []


def test_a_broken_entry_does_not_take_a_good_ones_name(node):
    node.write({**node.entry, "id": "own-2"}, "junk")
    node.box.tick()
    assert node.box.states() == {"space": "ok", "own-2": "ok", "own.2": "unavailable"}


def test_entries_without_an_id_of_their_own_are_shown_too(node):
    node.write({**node.entry, "id": "space"}, "junk", {**node.entry, "id": "Bad Id"}, node.entry)
    node.box.tick()
    assert node.box.states() == {
        "space": "ok", "own.1": "unavailable", "own.2": "unavailable", "own.3": "unavailable",
        "node": "ok",
    }  # fmt: skip
    node.file.write_text('{"own": {}}')
    node.box.tick()
    assert "not a list" in node.box.view()["settings_error"]
    assert node.box.states()["node"] == "ok"  # the last good file stays in force


@pytest.mark.parametrize(
    ("code", "why"),
    [
        ("print('{')", "did not print one JSON object"),
        ("print('[1]')", "did not print one JSON object"),
        ("print('{\"other\": 1}')", "none of its figures"),
        ("print('{\"quality\": \"high\"}')", "none of its figures"),
        ("import sys; sys.exit('no such node')", "failed (1): no such node"),
        ("import time; time.sleep(9)", "no answer in 1 s"),
    ],
)
def test_a_command_that_fails_is_shown_and_is_no_figure(node, code, why):
    entry = {**node.entry, "command": [sys.executable, "-c", code], "timeout_s": 1}
    with pytest.raises(RuntimeError) as failed:
        own.make(entry).read(Context())
    assert why in str(failed.value)


def test_a_command_never_meets_a_shell(node, tmp_path):
    code = "import json, sys; print(json.dumps({'quality': len(sys.argv[1])}))"
    entry = {**node.entry, "command": [sys.executable, "-c", code, f"$(touch {tmp_path}/ran); *"]}
    own.make(entry).read(Context())
    assert not (tmp_path / "ran").exists()


def up(entry):
    (reading,) = own.make({"id": "x", "title": "X", **entry}).read(Context())
    return bool(reading.values["up"])


@pytest.mark.parametrize(
    ("said", "running"),
    [
        ("running Up 7 hours\n", True),
        ("running Up 7 hours (healthy)\n", True),
        ("running Up 7 hours (unhealthy)\n", False),
        ("restarting Restarting (1) 5 seconds ago\n", False),
        ("exited Exited (0) 2 days ago\n", False),
        ("", False),  # gone
    ],
)
def test_a_container(monkeypatch, said, running):
    monkeypatch.setattr(own, "output", lambda argv, wait: said)
    assert up({"kind": "container", "container": "node"}) is running


def test_docker_not_answering_is_not_the_containers_fault(monkeypatch):
    monkeypatch.setattr(own, "output", lambda argv, wait: None)
    with pytest.raises(RuntimeError, match="Docker does not answer"):
        up({"kind": "container", "container": "node"})


@pytest.mark.parametrize(
    ("active", "sub", "running"),
    [("active", "running", True), ("activating", "auto-restart", False),
     ("activating", "start", True), ("failed", "failed", False), ("inactive", "dead", False)],
)  # fmt: skip
def test_a_service(monkeypatch, active, sub, running):
    asked = []
    said = f"LoadState=loaded\nActiveState={active}\nSubState={sub}\n"
    monkeypatch.setattr(own, "output", lambda argv, wait: asked.append(argv) or said)
    assert up({"kind": "unit", "unit": "sshd.service", "system": True}) is running
    assert "--user" not in asked[0]
    assert up({"kind": "unit", "unit": "mine.service"}) is running
    assert "--user" in asked[1]


def test_a_service_that_crashes_and_is_started_again_is_not_up(monkeypatch):
    restarts = iter([3, 3, 4, 5, 5])
    said = "LoadState=loaded\nActiveState=active\nSubState=running\nNRestarts={}\n"
    monkeypatch.setattr(own, "output", lambda *_: said.format(next(restarts)))
    check = own.make({"id": "x", "title": "X", "kind": "unit", "unit": "x.service"})
    seen = [check.read(Context())[0].values["up"] for _ in range(5)]
    assert seen == [True, True, False, False, True]


def test_a_service_this_computer_does_not_have(monkeypatch):
    monkeypatch.setattr(own, "output", lambda *_: "LoadState=not-found\nActiveState=inactive\n")
    with pytest.raises(RuntimeError, match="no service x.service"):
        up({"kind": "unit", "unit": "x.service"})


def test_a_web_address():
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/" else 500)
            self.end_headers()

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Page) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{server.server_address[1]}"
        assert up({"kind": "http", "url": f"{address}/"})
        assert not up({"kind": "http", "url": f"{address}/broken"})
        server.shutdown()
    assert not up({"kind": "http", "url": address, "timeout_s": 1})
    with pytest.raises(RuntimeError, match="cannot be used"):
        up({"kind": "http", "url": "http://127.0.0.1:1/a page"})


def test_one_that_stops_alerts_and_settles(tmp_path, monkeypatch):
    said = ["running Up 1 hour"]
    monkeypatch.setattr(own, "output", lambda *_: said[0])
    (tmp_path / "senses.json").write_text(json.dumps({"own": [
        {"id": "x", "title": "X", "kind": "container", "container": "x", "interval_s": 10,
         "hold_s": 20, "level": "warn"}
    ]}))  # fmt: skip
    box = Box(tmp_path)
    box.tick()
    said[0] = ""
    for _ in range(3):
        box.tick()
    assert box.sent == [("x", WARN, "The container x is not running or not healthy")]
    said[0] = "running Up 1 second"
    box.tick()
    assert box.states() == {"x": "ok"}
    assert box.history.alerts(open_only=True) == []


def test_figures_shown_again_are_written_once(tmp_path):
    class Daily(Space):
        fresh = True

        def read(self, ctx):
            return [Reading({"free": 50.0}, fresh=self.fresh)]

    daily = Daily()
    box = Box(tmp_path, daily)
    box.tick(60)
    daily.fresh = False
    for _ in range(5):
        box.tick(60)
    count = box.history._db.execute("SELECT count(*) FROM minutes").fetchone()[0]
    assert count == 1
    assert box.states() == {"space": "ok"}


def test_the_usual_reaches_the_check_once_it_is_known(tmp_path):
    seen = []

    class Asks(Space):
        def read(self, ctx):
            seen.append(ctx.usual("free", "/"))
            return super().read(ctx)

    with_past = History(tmp_path / "health.db")
    now = int(time.time())
    box = Box(tmp_path, Asks())
    box.tick()
    for day in range(40):
        with_past._db.execute(
            "INSERT INTO hours VALUES ('space.free:/', ?, 40, 40)", (now - day * DAY_S,)
        )
    with_past._db.commit()
    box.tick()
    assert seen == [None, 40]


