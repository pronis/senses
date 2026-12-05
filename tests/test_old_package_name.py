"""`hai_senses` still imports, as an alias of `senses` (rename plan R2)."""

import subprocess
import sys
from pathlib import Path

CHECKS = """
import warnings
from unittest import mock
warnings.simplefilter("error")
import hai_senses.queue as old
import senses.queue as new
assert old is new and new.__spec__.name == "senses.queue", new.__spec__
import hai_senses, senses
assert hai_senses is senses
with mock.patch("hai_senses.queue.SenseQueue", "patched"):
    assert new.SenseQueue == "patched"
print("ok")
"""


def run(*args, env=None):
    cmd = [sys.executable, *args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)


def test_alias_is_the_same_module_and_patches_reach_it():
    done = run("-c", CHECKS)
    assert done.returncode == 0 and done.stdout.strip() == "ok", done.stderr


def test_import_emits_no_warning():
    assert run("-W", "error", "-c", "import hai_senses").returncode == 0


def test_python_m_old_name_runs_the_new_main(tmp_path):
    # No token files: main() exits 2 with ConfigError instead of starting the door on :18702.
    env = {
        "PATH": "",
        "HAI_TOKEN_FILE": str(tmp_path / "none"),
        "HAI_TOKEN_DIR": str(tmp_path / "nodir"),
    }
    old = run("-m", "hai_senses", env=env)
    new = run("-m", "senses", env=env)
    assert old.returncode == new.returncode == 2
    assert old.stderr == new.stderr and "hai-senses:" in new.stderr


def test_plain_name_is_this_repos_package():
    # Not a namespace package or a same-named folder on sys.path (the composition root has one).
    done = run("-c", "import senses; print(senses.__file__)")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() != "None"
    src = Path(__file__).resolve().parents[1] / "src"
    assert Path(done.stdout.strip()).resolve().parent == (src / "senses").resolve()
