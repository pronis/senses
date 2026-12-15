"""The crashes check, on lines copied from a real journal."""

import json
import time

import pytest
from test_health import Box

from senses.checks import crashes

PATTERN = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F"
DAY = 86400.0


STOPPED = "Stopped target multi-user.target - Multi-User System.\n"
OPENED = "System Journal (/var/log/journal/H) is 3.9G, max 4G, 0B free.\n"


def line(exe):
    """One crash as `journalctl -o json --output-fields=…` prints it."""
    exe, inside = exe if isinstance(exe, tuple) else (exe, None)
    said = {"__SEQNUM": "136340321", "_BOOT_ID": "5aecc134e8a3", "COREDUMP_EXE": exe}
    said["COREDUMP_CONTAINER_CMDLINE"] = inside
    return json.dumps({k: v for k, v in said.items() if v is not None})


@pytest.fixture
def computer(tmp_path, monkeypatch):
    """A computer that is told what crashed and how its last start ended."""

    class Computer:
        found: list | None = []
        ended: str | None = "Journal stopped\n"
        stopped: str | None = STOPPED
        last = 1797332743.749717
        root = tmp_path / "root"

        def output(self, argv, *_):
            if "UNIT=multi-user.target" in argv:
                return self.stopped
            if "short-unix" in argv:
                return f"{self.last} computer kernel: usb 1-2: new device\n"
            if "-b" in argv:
                return self.ended
            return None if self.found is None else "".join(f"{line(p)}\n" for p in self.found)

        def up(self, seconds):
            (self.root / "proc/uptime").write_text(f"{seconds:.2f} 475603.24\n")

    here = Computer()
    pattern = here.root / "proc/sys/kernel/core_pattern"
    pattern.parent.mkdir(parents=True)
    pattern.write_text(PATTERN)
    here.up(60)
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
    ("ended", "stopped", "told"),
    [
        ("Journal stopped\n", STOPPED, 0),
        (OPENED, "", 1),
        (OPENED, STOPPED, 0),  # /var/log on a disk of its own: it is let go before the end
        (OPENED, None, 0),  # no answer
        ("", "", 0),  # not ours to read
        (None, "", 0),  # not kept
    ],
)
def test_a_computer_that_went_down_by_itself_is_told_at_its_next_start(
    computer, ended, stopped, told
):
    computer.ended, computer.stopped = ended, stopped
    computer.box.tick(60)
    when = time.strftime("%-d %B, %H:%M", time.localtime(computer.last))
    said = (f"crashes.cut_off:{when}", 1, f"It froze, crashed or lost power around {when}")
    assert computer.box.sent == [said] * told
    computer.up(DAY + 1)  # asleep for most of it
    computer.box.tick(60)
    assert not [a for a in computer.box.view()["alerts"] if a["state"] == "open"]


def test_each_time_it_goes_down_is_told(computer, monkeypatch):
    computer.ended, computer.stopped = OPENED, ""
    computer.box.tick(60)
    computer.last += 7200
    computer.box.runner._watches["crashes"].check = crashes.Crashes()  # started again
    computer.box.tick(7200)
    assert len(computer.box.sent) == 2


@pytest.mark.parametrize("silent", ["ended", "stopped", "timezone"])
def test_one_abrupt_end_is_told_once(computer, monkeypatch, silent):
    """Whatever the journal answers an hour later, and wherever the computer is by then."""
    computer.ended, computer.stopped = OPENED, ""
    computer.box.tick(60)
    (alert,) = computer.box.sent
    if silent == "timezone":
        monkeypatch.setattr(crashes.time, "localtime", time.gmtime)
        monkeypatch.setattr(crashes.time, "strftime", lambda *_: "another hour")
    else:
        setattr(computer, silent, None)
    computer.up(3700)
    for answer in (None, OPENED):
        computer.box.runner._watches["crashes"].check = crashes.Crashes()
        computer.box.tick(60)
        assert computer.box.open() == [alert[0]]
        computer.ended, computer.stopped = answer or OPENED, ""
    assert computer.box.sent == [alert]


def test_no_answer_about_crashes_leaves_the_alert_standing(computer):
    computer.found = ["/usr/bin/dolphin"] * 3
    computer.box.tick(60)
    computer.found = None
    for _ in range(8):
        computer.box.tick(60)
    assert computer.box.states() == {"crashes": "unavailable"}
    assert [a["state"] for a in computer.box.view()["alerts"]] == ["open"]


def test_a_first_start_without_crashes_is_fine(computer):
    computer.ended = None
    computer.box.tick(60)
    assert computer.box.states() == {"crashes": "ok"}


def test_a_program_in_a_container_is_counted_as_ones_own(computer):
    computer.found = [("/usr/bin/python3", "/usr/bin/containerd-shim-runc-v2 -id 1")] * 4
    computer.found += [("/app/release", "bash -c ./run")]
    computer.found += [("/usr/bin/cupsd", "/usr/lib/systemd/systemd --user")]  # a shielded service
    computer.found += [("/app/bin/gimp", "/usr/bin/bwrap --args 42")]
    computer.found += [("/usr/lib/webkit/WebKitWebProcess", "/usr/libexec/flatpak-bwrap --args 4")]
    computer.box.tick(60)
    first, *programs = computer.box.view()["checks"][0]["readings"]
    assert (first["values"]["total"], first["values"]["unnamed"]) == (3, 5)
    assert {p["subject"] for p in programs} == {"cupsd", "gimp", "WebKitWebProcess"}


def test_a_computer_that_keeps_no_record_does_not_claim_there_were_none(computer):
    computer.ended = None
    computer.found = None
    computer.box.tick(60)
    assert computer.box.states() == {"crashes": "unavailable"}
    (computer.root / "proc/sys/kernel/core_pattern").write_text("|/usr/share/apport/apport -p%p")
    computer.found = []
    computer.box.tick(60)
    assert computer.box.states() == {"crashes": "unavailable"}
