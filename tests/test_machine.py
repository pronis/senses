"""The machine adapter: its vitals keep flowing whatever the health checks beside them do."""

import json

from conftest import TOKEN
from support import running_ingest

from adapters import machine
from senses.config import Config
from senses.history import History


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


def test_a_broken_history_is_tried_again_and_never_raises(tmp_path, monkeypatch, caplog):
    clock = [100.0]
    monkeypatch.setattr(machine.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(machine.Runner, "tick", lambda self, vitals: None)
    (tmp_path / "state").mkdir()
    (tmp_path / "state/health.db").write_text("not a database, and long enough to be read as one")
    health = machine.Health(config(tmp_path))
    health.tick({})
    health.tick({})
    assert caplog.text.count("health checks stopped") == 1
    assert (tmp_path / "state/health.db").read_text().startswith("not a database")

    (tmp_path / "state/health.db").unlink()
    clock[0] += 61
    health.tick({})
    assert health._runner is not None
    History(tmp_path / "state/health.db").close()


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


def test_a_notice_that_did_not_go_out_is_said_so(tmp_path, monkeypatch, caplog):
    assert machine.notice(sender(tmp_path, "echo nobody there >&2; exit 1"), alert()) is False
    assert "nobody there" in caplog.text
    assert machine.notice((str(tmp_path / "gone"),), alert()) is False
    monkeypatch.setattr(machine, "NOTICE_TIMEOUT_S", 0.1)
    assert machine.notice(sender(tmp_path, "exec sleep 5"), alert()) is False


def test_the_runner_is_given_the_sender_only_when_there_is_one(tmp_path, monkeypatch):
    monkeypatch.setattr(machine.Runner, "tick", lambda self, vitals: None)
    for program, sends in (("", False), ("/usr/bin/python /x/notify.py", True)):
        env = {"PRONIS_SENSES_NOTIFY": program, "PRONIS_SENSES_HEALTH": str(tmp_path / "h.db"),
               "PRONIS_SENSES_SETTINGS": str(tmp_path / "s.json")}  # fmt: skip
        health = machine.Health(Config.from_env(env))
        health.tick({})
        assert (health._runner._notify is not None) is sends
        if sends:
            assert health._runner._notify.args == (("/usr/bin/python", "/x/notify.py"),)
