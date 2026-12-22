"""The machine adapter: its vitals keep flowing whatever the health checks beside them do."""

import json
import time
from contextlib import closing
from dataclasses import replace

from conftest import TOKEN
from support import running_ingest

from adapters import machine
from senses.checks import Check, Metric, Reading, Rule
from senses.config import Config
from senses.history import History


class Full(Check):
    id, title, interval_s = "full", "Full", 5
    metrics = {"free": Metric("Free", "%")}
    rules = (Rule("free", "Nearly full", "{free:.0f}% left", critical=5, below=True),)

    def read(self, ctx):
        return [Reading({"free": 1})]


def box(root, ram_available):
    for path, text in {
        "proc/stat": "cpu 10 0 10 80 0 0 0\n",
        "proc/meminfo": f"MemTotal: 1000 kB\nMemAvailable: {ram_available} kB\n",
        "proc/self/mounts": "",
        "sys/class/thermal/thermal_zone0/type": "x86_pkg_temp\n",
        "sys/class/thermal/thermal_zone0/temp": "61000\n",
    }.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)


def test_an_edge_is_one_event_and_the_context_file_keeps_its_shape(tmp_path, queue_path):
    env = {"PRONIS_CONTEXT_DIR": str(tmp_path / "context")}
    state, limits = machine.MachineState(), machine.Limits()
    with running_ingest(queue_path) as (server, queue):
        kinds = []
        for now, available in enumerate((500, 80, 120, 300)):
            box(tmp_path, available)
            kinds.append(
                machine.poll_once(tmp_path, server.url, TOKEN, state, limits, now, env)
            )
        assert kinds == [[], ["memory_high"], [], ["memory_ok"]]
        assert queue.pending() == 2
    written = json.loads((tmp_path / "context/machine.json").read_text())
    assert written.pop("written_at") > 0
    assert written == {"cpu_temp_c": 61, "ram_pct": 70}


def config(tmp_path):
    return Config(tokens={}, health_path=str(tmp_path / "state/health.db"),
                  settings_path=str(tmp_path / "senses.json"))  # fmt: skip


def test_the_health_checks_run_on_the_vitals_the_adapter_read(tmp_path, monkeypatch):
    ticks = []
    monkeypatch.setattr(machine.Runner, "tick", lambda self, vitals: ticks.append(vitals))
    machine.Health(config(tmp_path)).tick({"ram_pct": 40})
    assert ticks == [{"ram_pct": 40}]


def test_a_disk_already_full_at_the_start_is_still_told_and_written_down_later(
    tmp_path, monkeypatch, caplog
):
    """With no room for the history there was no runner, so no check and no notice at all."""
    clock, sent = [100.0], []
    monkeypatch.setattr(machine.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(machine.checks, "core", lambda: [Full()])
    monkeypatch.setattr(machine, "notice", lambda program, alert: sent.append(alert["key"]) or True)
    file = tmp_path / "state/health.db"
    file.parent.mkdir()
    file.write_text("not a database, and long enough to be read as one")
    health = machine.Health(replace(config(tmp_path), notify=("say",)))

    def ticks(count):
        for _ in range(count):
            clock[0] += 5
            health.tick({})
            time.sleep(0.02)  # the check reads in a thread of its own

    ticks(5)
    assert sent == ["full"]
    assert caplog.text.count("health history cannot be opened") == 1
    assert file.read_text().startswith("not a database")

    file.unlink()
    ticks(20)
    with closing(History(file)) as history:
        (stored,) = history.alerts()
        assert (stored["key"], stored["resolved_at"]) == ("full", None)
        assert history.checks()[0] is not None
    assert sent == ["full"]


def test_the_file_found_again_keeps_one_row_per_alert(tmp_path):
    """The file can hold alerts from before: the one still standing goes on, the other ends."""
    file = tmp_path / "health.db"

    def runner(history):
        return machine.Runner([Full()], history, tmp_path / "none.json", start=lambda job: job())

    with closing(History(file)) as history:
        runner(history).tick({}, now=0, at=1000)
        (before,) = history.alerts()
        history.save_alert({**before, "id": None, "key": "gone"})
    adrift = runner(History(":memory:"))
    adrift.tick({}, now=100, at=2000)
    with closing(History(file)) as history:
        adrift.move(history, at=2100)
        adrift.tick({}, now=200, at=2100)
        rows = {alert["key"]: alert for alert in history.alerts()}
        assert len(history.alerts()) == 2
        assert (rows["full"]["id"], rows["full"]["resolved_at"]) == (before["id"], None)
        assert rows["full"]["opened_at"] == 1000
        assert rows["gone"]["resolved_at"] == 2100


def alert(**given):
    return {"key": "disk:/", "level": 1, "title": "Little free disk space",
            "text": "55 GB free on / (7%)", **given}  # fmt: skip


def sender(tmp_path, script):
    program = tmp_path / "notify"
    program.write_text(f"#!/bin/sh\n{script}\n")
    program.chmod(0o755)
    return (str(program),)


def test_an_alert_goes_out_as_one_notice_with_its_own_name(tmp_path):
    program = sender(tmp_path, f'printf "%s\\n" "$@" > {tmp_path}/said')
    assert machine.notice(program, alert(text="--urgency=low $(id)")) is True
    assert (tmp_path / "said").read_text().splitlines() == [
        "--title=Little free disk space", "--body=--urgency=low $(id)", "--urgency=normal",
        "--key=health:disk:/", "--ref=health:disk:/",
    ]  # fmt: skip
    machine.notice(program, alert(level=2))
    assert "--urgency=critical" in (tmp_path / "said").read_text()


def test_a_line_a_check_tells_goes_out_through_the_same_sender_and_may_be_quiet(tmp_path):
    program = sender(tmp_path, f'printf "%s\\n" "$@" > {tmp_path}/said')
    assert machine.say(program, "Web sign-in: a@example.invalid", "$(id)", True) is True
    assert (tmp_path / "said").read_text().splitlines() == [
        "--title=Web sign-in: a@example.invalid", "--body=$(id)", "--urgency=normal", "--quiet",
    ]  # fmt: skip
    machine.say(program, "t", "b")
    assert "--quiet" not in (tmp_path / "said").read_text()
    assert machine.say(sender(tmp_path, "exit 1"), "t", "b") is False


def test_a_notice_that_did_not_go_out_is_said_so(tmp_path, monkeypatch, caplog):
    assert machine.notice(sender(tmp_path, "echo nobody there >&2; exit 1"), alert()) is False
    assert "nobody there" in caplog.text
    assert machine.notice((str(tmp_path / "gone"),), alert()) is False
    monkeypatch.setattr(machine, "NOTICE_TIMEOUT_S", 0.1)
    assert machine.notice(sender(tmp_path, "exec sleep 5"), alert()) is False


def test_the_runner_is_given_the_sender_only_when_there_is_one(tmp_path, monkeypatch):
    monkeypatch.setattr(machine.Runner, "tick", lambda self, vitals: None)
    token = tmp_path / "token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    for program, sends in (("", False), ("/usr/bin/python /x/notify.py", True)):
        env = {"PRONIS_SENSES_NOTIFY": program, "PRONIS_SENSES_HEALTH": str(tmp_path / "h.db"),
               "PRONIS_SENSES_SETTINGS": str(tmp_path / "s.json"),
               "PRONIS_TOKEN_FILE": str(token),
               "PRONIS_TOKEN_DIR": str(tmp_path / "none")}  # fmt: skip
        health = machine.Health(Config.from_env(env))
        health.tick({})
        assert (health._runner._notify is not None) is sends
        if sends:
            assert health._runner._notify.args == (("/usr/bin/python", "/x/notify.py"),)
