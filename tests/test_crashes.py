"""The crashes check, on lines copied from a real journal."""

import json

import pytest
from test_health import Box

from senses.checks import crashes

PATTERN = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F"
DAY = 86400.0


def line(exe):
    """One crash as `journalctl -o json --output-fields=COREDUMP_EXE` prints it."""
    said = {"__SEQNUM": "136340321", "_BOOT_ID": "5aecc134e8a3", "COREDUMP_EXE": exe}
    return json.dumps({k: v for k, v in said.items() if v is not None})


@pytest.fixture
def computer(tmp_path, monkeypatch):
    """A computer that is told what crashed and how its last start ended."""

    class Computer:
        found: list | None = []
        ended: str | None = "Journal stopped\n"
        root = tmp_path / "root"

        def output(self, argv, *_):
            if "-b" in argv:
                return self.ended
            return None if self.found is None else "".join(f"{line(p)}\n" for p in self.found)

    here = Computer()
    pattern = here.root / "proc/sys/kernel/core_pattern"
    pattern.parent.mkdir(parents=True)
    pattern.write_text(PATTERN)
    monkeypatch.setattr(crashes, "output", here.output)
    here.box = Box(tmp_path, crashes.Crashes())
    here.box.runner._root = here.root
    return here


def test_a_program_that_keeps_crashing_is_told_once_and_ends_a_day_later(computer):
    computer.found = ["/usr/bin/dolphin"] * 2
    computer.box.tick(60)
    assert computer.box.sent == []
    computer.found += ["/usr/bin/dolphin (deleted)"]  # updated while it ran
    for _ in range(3):
        computer.box.tick(60)
    assert computer.box.sent == [
        ("crashes:dolphin", 1, "dolphin crashed 3 times in the last 24 hours")
    ]
    computer.found = []
    for _ in range(8):
        computer.box.tick(60)
    assert [a["state"] for a in computer.box.view()["alerts"]] == ["resolved"]


def test_what_is_being_built_is_counted_and_never_named(computer):
    computer.found = ["/home/x/repo/build/secret-name"] * 40 + ["/tmp/o"] * 9
    computer.found += ["/usr/bin/timeout", "/usr/bin/strace"] * 9  # they end as what they ran
    computer.found += [None, [47, 255]]  # gone too soon, and a path that is no text
    computer.box.tick(60)
    assert computer.box.sent == []
    (check,) = computer.box.view()["checks"]
    (shown,) = check["readings"]
    assert shown["values"] == {"total": 0, "unnamed": 51, "cut_off": 0}


@pytest.mark.parametrize(
    ("ended", "told"),
    [
        ("Journal stopped\n", 0),
        ("System Journal (/var/log/journal/H) is 3.9G, max 4G, 0B free.\n", 1),
        ("", 0),  # not ours to read
        (None, 0),  # not kept
    ],
)
def test_a_computer_that_went_down_by_itself_is_told_at_its_next_start(computer, ended, told):
    computer.ended = ended
    computer.box.tick(60)
    said = ("crashes.cut_off", 1, "Before its last start it froze, crashed or lost power")
    assert computer.box.sent == [said] * told
    computer.box.tick(DAY)
    assert not [a for a in computer.box.view()["alerts"] if a["state"] == "open"]


def test_a_computer_that_keeps_no_record_does_not_claim_there_were_none(computer):
    computer.ended = None
    computer.found = None
    computer.box.tick(60)
    assert computer.box.states() == {"crashes": "unavailable"}
    (computer.root / "proc/sys/kernel/core_pattern").write_text("|/usr/share/apport/apport -p%p")
    computer.found = []
    computer.box.tick(60)
    assert computer.box.states() == {"crashes": "unavailable"}
