"""The state folder is picked at each use: new when it exists, else old, else new."""

import json
import subprocess
from pathlib import Path

import pytest

from senses import context_files
from senses.channel import SensesChannel
from senses.config import Config
from senses.state import state_path

SCRIPT = Path(__file__).resolve().parent.parent / "adapters" / "dream_gate.sh"
NEW, OLD = ".local/state/pronis/senses", ".local/state/hai-senses"
CASES = {
    "only old": ((OLD,), OLD),
    "only new": ((NEW,), NEW),
    "both": ((OLD, NEW), NEW),
    "neither": ((), NEW),
}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def lay(home, folders, name):
    for folder in folders:
        (home / folder).mkdir(parents=True, exist_ok=True)
        (home / folder / name).write_bytes(b"x")


@pytest.mark.parametrize(("folders", "picked"), CASES.values(), ids=CASES)
def test_the_queue_path_is_picked_per_file(home, folders, picked):
    lay(home, folders, "queue.db")
    assert state_path("queue.db") == home / picked / "queue.db"
    assert Path(Config(tokens={}).queue_path) == home / picked / "queue.db"
    assert Path(SensesChannel()._queue_path) == home / picked / "queue.db"


@pytest.mark.parametrize(("folders", "picked"), CASES.values(), ids=CASES)
def test_the_context_dir_is_picked_per_use(home, folders, picked):
    lay(home, folders, "context")
    assert context_files.context_dir({}) == home / picked / "context"


def test_the_pick_follows_a_move_made_while_running(home):
    lay(home, (OLD,), "queue.db")
    assert state_path("queue.db") == home / OLD / "queue.db"
    lay(home, (NEW,), "queue.db")
    assert state_path("queue.db") == home / NEW / "queue.db"


def gate(home):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home)}
    done = subprocess.run(["sh", str(SCRIPT)], capture_output=True, text=True, env=env, check=True)
    return json.loads(done.stdout)


@pytest.mark.parametrize(("folders", "picked"), CASES.values(), ids=CASES)
def test_the_shell_gate_picks_the_same_way(home, folders, picked):
    lay(home, folders, "queue.db")
    first = gate(home)
    if not folders:
        assert first["reason"] == "no queue db yet"
        return
    assert first["wakeAgent"] is True
    # the marker is picked on its own file: none exists yet, so the new folder takes it
    assert (home / NEW / "dream_gate.marker").exists()
    assert gate(home)["wakeAgent"] is False


def test_the_shell_gate_keeps_a_marker_in_the_old_folder(home):
    lay(home, (OLD,), "queue.db")
    lay(home, (OLD,), "dream_gate.marker")
    assert gate(home)["wakeAgent"] is True  # stamp differs from the marker's content
    assert not (home / NEW / "dream_gate.marker").exists()
    assert gate(home)["wakeAgent"] is False
