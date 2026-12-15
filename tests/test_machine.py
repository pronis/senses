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
