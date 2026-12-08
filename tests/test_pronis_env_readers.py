"""Every `HAI_X` reader also takes `PRONIS_X`, the new name first (rename plan F2/R3b)."""

import re
from pathlib import Path

from senses.config import Config
from senses.pronis_env import env_value

ROOT = Path(__file__).resolve().parent.parent
RAW_PY = re.compile(r"""(?:\.get|getenv|environ\[)\(?\s*["']HAI_""")
RAW_SH = re.compile(r"\$\{?HAI_")


def test_no_reader_takes_the_old_name_alone():
    files = [*ROOT.glob("src/senses/*.py"), *ROOT.glob("adapters/*.py")]
    files += ROOT.glob("adapters/*.sh")
    assert len(files) > 5
    bad = []
    for path in files:
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if RAW_PY.search(line) or (path.suffix == ".sh" and RAW_SH.search(line)):
                if "PRONIS_" not in line.split("HAI_")[0]:
                    bad.append(f"{path.name}:{n}: {line.strip()}")
    assert not bad, bad


def test_the_new_name_wins_then_the_old_then_the_default():
    assert env_value({}, "HAI_X", "d") == "d"
    assert env_value({"HAI_X": "old"}, "HAI_X", "d") == "old"
    assert env_value({"HAI_X": "old", "PRONIS_X": "new"}, "HAI_X", "d") == "new"
    assert env_value({"PRONIS_X": ""}, "HAI_X", "d") == ""


def test_config_reads_only_the_new_names(tmp_path):
    token = tmp_path / "token"
    token.write_text("t" * 32)
    token.chmod(0o600)
    config = Config.from_env({
        "PRONIS_TOKEN_FILE": str(token),
        "PRONIS_TOKEN_DIR": str(tmp_path / "nodir"),
        "PRONIS_SENSES_PORT": "1234",
        "PRONIS_SENSES_QUEUE": "q.db",
        "PRONIS_SENSES_HOST": "0.0.0.0",
        "PRONIS_SENSES_ALLOW_LAN": "1",
    })
    assert (config.port, config.queue_path, config.host) == (1234, "q.db", "0.0.0.0")
