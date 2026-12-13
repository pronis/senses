"""No tracked file says `hai` outside the list of what must (rename plan F7b)."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# `hai` as a word, prefix or suffix of a name (`HAI_X`, `hai-senses`), never inside `chain`.
OLD = re.compile(r"(?<![A-Za-z])hai(?![A-Za-z])|haictl", re.IGNORECASE)

# File -> why the old spelling stays in it whole.
ALLOWED = {
    "tests/test_no_old_name.py": "this list",
    "BATCH.md": "dated report of finished batches: history",
    "PROGRESS.md": "dated progress log: history",
}
# Line pattern -> why that spelling stays.
LINES = {
    r"\.local/state/hai-senses": "the old state folder, read per use until a box has run the move",
    r"hai-senses-matrix": "default Matrix device id: the homeserver knows the login by it",
    r"HAI OS Fabric Specs": "the title of a note in the owner's vault",
}
SKIP_FILES = {"uv.lock"}


def tracked():
    cmd = ["git", "ls-files", "--cached", "--others", "--exclude-standard"]
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True)
    return [f for f in out.stdout.splitlines() if f not in SKIP_FILES and (ROOT / f).is_file()]


def test_nothing_says_hai_outside_the_list():
    files = tracked()
    assert len(files) > 20
    allowed_lines = [re.compile(p) for p in LINES]
    bad = []
    for name in files:
        if OLD.search(name):
            bad.append(f"{name}: in the file name")
        elif name not in ALLOWED:
            text = (ROOT / name).read_text(errors="replace")
            for n, line in enumerate(text.splitlines(), 1):
                if OLD.search(line) and not any(p.search(line) for p in allowed_lines):
                    bad.append(f"{name}:{n}: {line.strip()[:100]}")
    assert not bad, "\n".join(bad)


def test_the_list_names_only_files_that_exist():
    assert set(ALLOWED) <= set(tracked())
