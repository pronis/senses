"""nanoclaw-style zero-token change gate: cheap enough to run every tick
without touching the network — a stat() on the queue db, nothing else.

The live AFK half (dream_gate.py) needs AW on :5600, which a sandboxed test
run cannot reach (its own network namespace) — that half is exercised in
test_dream_gate.py against a fake AW server instead; this file only covers
the local, network-free change gate.
"""

import json
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "adapters" / "dream_gate.sh"


def run_gate(tmp_path, queue_db):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path),
        "PRONIS_SENSES_QUEUE": str(queue_db),
        "PRONIS_DREAM_GATE_MARKER": str(tmp_path / "dream_gate.marker"),
    }
    result = subprocess.run(
        ["sh", str(SCRIPT)], capture_output=True, text=True, env=env, check=True
    )
    return json.loads(result.stdout)


def test_wakes_on_the_first_tick_once_a_queue_exists(tmp_path):
    queue_db = tmp_path / "queue.db"
    queue_db.write_bytes(b"x")
    assert run_gate(tmp_path, queue_db) == {
        "wakeAgent": True,
        "reason": "queue changed since last tick",
    }


def test_does_not_wake_again_when_nothing_changed_since_the_last_tick(tmp_path):
    queue_db = tmp_path / "queue.db"
    queue_db.write_bytes(b"x")
    run_gate(tmp_path, queue_db)
    assert run_gate(tmp_path, queue_db) == {
        "wakeAgent": False,
        "reason": "queue unchanged since last tick",
    }


def test_wakes_again_once_the_queue_changes(tmp_path):
    queue_db = tmp_path / "queue.db"
    queue_db.write_bytes(b"x")
    run_gate(tmp_path, queue_db)
    queue_db.write_bytes(b"xy")  # size differs even at the same mtime second
    assert run_gate(tmp_path, queue_db)["wakeAgent"] is True


def test_does_not_wake_when_there_is_no_queue_yet(tmp_path):
    queue_db = tmp_path / "not_created.db"
    assert run_gate(tmp_path, queue_db) == {
        "wakeAgent": False,
        "reason": "no queue db yet",
    }


def test_the_gate_reads_the_new_names(tmp_path):
    queue_db = tmp_path / "q.db"
    queue_db.write_text("x")
    marker = tmp_path / "m"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "PRONIS_SENSES_QUEUE": str(queue_db),
           "PRONIS_DREAM_GATE_MARKER": str(marker)}
    subprocess.run(["sh", str(SCRIPT)], capture_output=True, text=True, env=env, check=True)
    assert marker.exists()
