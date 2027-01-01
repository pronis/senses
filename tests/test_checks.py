"""The core checks, on fake /proc and /sys trees and on what systemctl and journalctl print."""

import pytest

from senses import checks
from senses.checks import Context, disk, memory, services
from senses.checks.disk import Disk
from senses.checks.heat import Heat
from senses.checks.memory import Memory
from senses.checks.services import Services
from senses.health import Latch

GB = 10**9


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)


def only(readings):
    (reading,) = readings
    return reading.values


def test_every_core_check_describes_each_number_it_holds_a_line_for():
    core = checks.core()
    assert [check.id for check in core] == [
        "disk", "memory", "heat", "graphics", "network", "speed", "traffic", "services",
        "crashes", "web",
    ]  # fmt: skip
    for check in core:
        assert check.title and check.about and check.metrics and check.rules
        for rule in check.rules:
            named = {rule.metric} | ({rule.also[0]} if rule.also else set())
            assert named <= set(check.metrics)
            # The sentence can be written from the check's own numbers.
            assert rule.text.format(subject="x", most="", **dict.fromkeys(check.metrics, 1.0))


# -- disk ----------------------------------------------------------------------------------------

MOUNTS = """\
/dev/nvme0n1p5 / ext4 rw,relatime 0 0
/dev/nvme0n1p5 /var/lib/docker/overlay ext4 rw 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
/dev/loop3 /snap/core/1 squashfs ro 0 0
/dev/sda1 /run/media/me/stick ext4 rw 0 0
/dev/sdb1 /home/my\\040files btrfs rw 0 0
tmpfs /tmp tmpfs rw 0 0
"""


def test_only_memory_and_heat_can_be_a_sessions_doing():
    blamed = {check.id: check.blames for check in checks.core() if check.blames}
    assert blamed == {"memory": "memory", "heat": "cpu"}


def test_only_real_disks_are_listed_and_each_once(tmp_path):
    write(tmp_path, "proc/self/mounts", MOUNTS)
    assert disk.mounts(tmp_path) == ["/", "/home/my files"]


def test_free_space_is_what_the_person_can_still_use(tmp_path, monkeypatch):
    write(tmp_path, "proc/self/mounts", "/dev/a / ext4 rw 0 0\n")
    write(tmp_path, "sys/class/hwmon/hwmon4/name", "nvme\n")
    write(tmp_path, "sys/class/hwmon/hwmon4/temp1_input", "52850\n")
    monkeypatch.setattr(Disk, "space", staticmethod(lambda point: (53 * GB, 742 * GB)))

    space, drive = Disk().read(Context(root=tmp_path))

    assert space.subject == "/"
    assert space.values == {"free_pct": pytest.approx(7.14, abs=0.01), "free_gb": 53.0}
    assert drive.values == {"drive_c": 52.85}


@pytest.mark.parametrize(
    ("free", "usable", "alerts"),
    [
        (0.7, 1, []),  # a /boot of its own, fresh: it was critical for good
        (0.3, 1, []),
        (0.04, 1, ["free_gb", "free_pct"]),  # and that same /boot once it is full
        (0.17, 1, []),  # an older /boot, with a few kernels in it
        (7.9, 40, []),  # a small disk, a fifth of it free
        (3.9, 40, ["free_gb", "free_pct"]),
        (9, 742, ["free_gb", "free_pct"]),
        (53, 742, ["free_pct"]),
        (320, 4000, []),
    ],
)
def test_little_space_is_judged_against_the_size_of_the_disk(
    tmp_path, monkeypatch, free, usable, alerts
):
    write(tmp_path, "proc/self/mounts", "/dev/a /x ext4 rw 0 0\n")
    monkeypatch.setattr(Disk, "space", staticmethod(lambda _: (int(free * GB), int(usable * GB))))
    # Yesterday it had twice as much free: on a small partition that is one update, not a trend.
    past = lambda *_: [(0, 2 * free), (86400 * 2, free)]  # noqa: E731
    values = only(Disk().read(Context(root=tmp_path, past=past)))
    assert ("days_left" in values) is (usable >= 20)
    crossed = []
    for rule in Disk.rules[:2]:
        latch = Latch()
        for moment in (0, rule.hold_s):
            latch.update(rule, {1: rule.warn, 2: rule.critical}, values, moment)
        crossed += [rule.metric] if latch.level else []
    assert sorted(crossed) == alerts


@pytest.mark.parametrize(
    ("past", "free", "days"),
    [
        ([], 50, None),
        ([(0, 60), (3600 * 23, 50)], 50, None),  # under a day of history
        ([(0, 80), (86400 * 2, 50)], 50, pytest.approx(50 / 15)),
        ([(0, 40), (86400 * 2, 50)], 50, disk.NEVER_DAYS),  # space was freed
    ],
)
def test_days_left_needs_a_day_of_history_and_a_disk_that_fills(past, free, days):
    assert disk.days_left(past, free) == days


def test_one_large_file_is_not_a_daily_rate():
    steady = [(hour * 3600, 52.0) for hour in range(30)]
    assert disk.days_left(steady, 34.0) == disk.NEVER_DAYS  # it came just now
    dipped = [(at, 34.0 if at > 27 * 3600 else free) for at, free in steady]
    assert disk.days_left(dipped, 34.0) == disk.NEVER_DAYS  # and stayed for two hours
    filling = [(hour * 3600, 60.0 - hour) for hour in range(30)]
    assert disk.days_left(filling, 31.0) == pytest.approx(31 / 24)


def test_a_temporary_file_is_not_a_critical_disk_but_the_last_10_gb_are_at_once():
    percent, size, _ = Disk.rules

    def level(rule, minutes, **values):
        latch = Latch()
        for minute in range(minutes):
            latch.update(rule, {1: rule.warn, 2: rule.critical}, values, minute * 60)
        return latch.level

    # 2026-12-15: 52 GB free fell to 34 for some minutes while a query sorted on disk.
    assert level(percent, 5, free_pct=4.6, free_gb=34) == 0
    assert level(percent, 11, free_pct=4.6, free_gb=34) == 2
    assert level(size, 1, free_gb=9, free_pct=1.2) == 2


# -- memory --------------------------------------------------------------------------------------

PRESSURE = (
    "some avg10=9.00 avg60=20.00 avg300=1.00 total=5\n"
    "full avg10=0.14 avg60=12.50 avg300=0.14 total=4\n"
)


def test_memory_reads_what_is_left_what_stalls_and_what_was_closed(tmp_path, monkeypatch):
    write(tmp_path, "proc/meminfo", "MemTotal: 100 kB\nSwapTotal: 1000 kB\nSwapFree: 250 kB\n")
    write(tmp_path, "proc/pressure/memory", PRESSURE)
    write(tmp_path, "proc/vmstat", "nr_free 1\noom_kill 3\n")
    # The second line is what earlyoom prints each time it starts; the last a name that lies.
    printed = (
        '{"MESSAGE":"sending SIGTERM to process 1 uid 1000 \\"brave\\": oom_score 800"}\n'
        '{"MESSAGE":"sending SIGTERM when mem avail <= 10.00% and swap free <= 10.00%,"}\n'
        '{"MESSAGE":"mem avail: 9 of 10 MiB \\"sending SIGTERM to process 2\\""}\n'
    )
    monkeypatch.setattr(memory, "output", lambda argv: printed)
    check = Memory()

    first = only(check.read(Context(root=tmp_path, vitals={"ram_pct": 91}, now=0)))
    write(tmp_path, "proc/vmstat", "oom_kill 5\n")
    second = only(check.read(Context(root=tmp_path, vitals={"ram_pct": 91}, now=60)))
    later = only(check.read(Context(root=tmp_path, vitals={"ram_pct": 91}, now=900)))

    # The three kills from before the runner started are not news.
    assert first == {"free_pct": 9, "swap_free_pct": 25.0, "stall_pct": 12.5, "kills": 1}
    assert second["kills"] == 3
    assert later["kills"] == 1


def test_no_swap_is_none_left_and_what_a_kernel_lacks_is_left_out(tmp_path, monkeypatch):
    write(tmp_path, "proc/meminfo", "SwapTotal: 0 kB\nSwapFree: 0 kB\n")
    monkeypatch.setattr(memory, "output", lambda argv: None)
    assert only(Memory().read(Context(root=tmp_path, vitals={"ram_pct": 50}))) == {
        "free_pct": 50, "swap_free_pct": 0.0,
    }  # fmt: skip


def test_limits_set_for_the_older_events_still_count(monkeypatch):
    monkeypatch.setenv("PRONIS_MACHINE_RAM_HIGH_PCT", "80")
    monkeypatch.setenv("PRONIS_MACHINE_CPU_HOT_C", "97")
    assert Memory().rules[0].warn == 20
    assert (Heat().rules[0].warn, Heat().rules[0].critical) == (97, 102)


def test_a_computer_with_no_processor_sensor_has_no_heat_reading():
    assert Heat().read(Context()) == []
    assert only(Heat().read(Context(vitals={"cpu_pct": 4}))) == {"cpu_pct": 4}


# -- services ------------------------------------------------------------------------------------


def unit(name, **over):
    shown = {
        "Id": f"{name}.service", "Type": "exec", "ActiveState": "active", "SubState": "running",
        "NRestarts": "0", "TriggeredBy": "", "WantedBy": "pronis.target", "ConditionResult": "yes",
    } | over  # fmt: skip
    return "\n".join(f"{key}={value}" for key, value in shown.items())


STOPPED = {"ActiveState": "inactive", "SubState": "dead"}
MISSING = {"ActiveState": "failed", "SubState": "failed", "ExecMainStatus": "127"}


@pytest.mark.parametrize(
    ("over", "down"),
    [
        ({}, False),
        ({"ActiveState": "failed"}, True),
        ({"ActiveState": "activating", "SubState": "auto-restart"}, True),
        (STOPPED, True),
        (STOPPED | {"Type": "oneshot"}, False),
        (STOPPED | {"TriggeredBy": "pronis-whisper.socket"}, False),
        (STOPPED | {"WantedBy": ""}, False),
        (STOPPED | {"ConditionResult": "no"}, False),  # switched off by its own condition
        # aw-sync on a box without ActivityWatch, as `systemctl show` prints it
        (MISSING | {"RestartPreventExitStatus": "127"}, False),
        (MISSING, True),  # a unit that does not expect its program to be missing
        (MISSING | {"RestartPreventExitStatus": "127", "ExecMainStatus": "1"}, True),
    ],
)
def test_down_means_stopped_when_it_should_be_up(over, down):
    (parsed,) = services.units(unit("pronis-x", **over))
    assert services.is_down(parsed) is down


def test_a_service_that_keeps_crashing_counts_from_its_first_crash(monkeypatch):
    shown = {}
    monkeypatch.setattr(
        services, "output", lambda argv: shown["now"] if argv[0] == "systemctl" else ""
    )
    check = Services()

    def minutes(now, **over):
        shown["now"] = unit("pronis-a", **over) + "\n\n" + unit("pronis-b")
        readings = {r.subject: r.values for r in check.read(Context(now=now))}
        assert readings["pronis-b"] == {"down_min": 0, "errors_h": 0}
        return readings["pronis-a"]["down_min"], readings[""]["down"]

    assert minutes(0) == (0, 0)
    assert minutes(60, NRestarts="1") == (0, 0)  # one restart that worked
    assert minutes(120, NRestarts="2") == (1, 1)
    assert minutes(240, NRestarts="2", ActiveState="failed") == (3, 1)
    assert minutes(300, NRestarts="3") == (4, 1)
    assert minutes(599, NRestarts="3") == (4, 1)  # up, not yet settled
    assert minutes(600, NRestarts="3") == (0, 0)


def test_a_timer_job_missing_between_runs_does_not_accumulate_downtime(monkeypatch):
    """systemctl show with a glob omits a finished oneshot, even between two failed runs."""
    check = Services()
    failed = unit("pronis-scheduler", Type="oneshot", ActiveState="failed", SubState="failed",
                  TriggeredBy="pronis-scheduler.timer")
    other = unit("pronis-gateway")

    def read(now, shown):
        monkeypatch.setattr(
            services, "output", lambda argv: shown if argv[0] == "systemctl" else ""
        )
        return {r.subject: r.values["down_min"] for r in check.read(Context(now=now)) if r.subject}

    assert read(0, failed)["pronis-scheduler"] == 0
    assert read(60, failed)["pronis-scheduler"] == 1
    assert read(90, other) == {"pronis-gateway": 0}
    assert read(120, failed)["pronis-scheduler"] == 2  # a brief gap is still the same trouble
    assert read(420, None) == {}  # no answer is not evidence of recovery
    assert read(480, failed)["pronis-scheduler"] == 8
    assert read(510, other) == read(810, other) == {"pronis-gateway": 0}
    assert read(900, failed)["pronis-scheduler"] == 0
    assert read(1500, failed)["pronis-scheduler"] == 10  # sustained failure still reaches critical


def test_a_restart_of_the_runner_does_not_forget_how_long_a_service_is_down(monkeypatch):
    """A critical alert resolved itself and came back as a warning a minute later."""
    shown = {}
    monkeypatch.setattr(
        services, "output", lambda argv: shown["now"] if argv[0] == "systemctl" else ""
    )
    check, standing = Services(), {"services.down:pronis-a": 1200.0}

    def minutes(now, standing, **over):
        shown["now"] = unit("pronis-a", **over)
        readings = check.read(Context(now=now, standing=standing))
        return next(r.values["down_min"] for r in readings if r.subject == "pronis-a")

    assert minutes(5000, standing, ActiveState="failed") == 21
    assert minutes(5060, standing, ActiveState="failed") == 22
    assert minutes(5100, standing) == 22  # up, not yet settled
    assert minutes(5360, standing) == 0


@pytest.mark.parametrize(
    ("metric", "line", "free", "usable", "raised"),
    [
        ("free_gb", 100, 90, 742, True),  # 12% free: the line was accepted and never counted
        ("free_gb", 5, 0.7, 1, False),  # moved to alert later: a small /boot stays quiet
        ("free_pct", 20, 140, 742, True),
        ("free_pct", 4, 120, 4000, False),  # 3% of a large disk is still plenty
    ],
)
def test_a_limit_moved_to_alert_sooner_counts_as_it_is(metric, line, free, usable, raised):
    rule = next(rule for rule in Disk.rules if rule.metric == metric)
    latch = Latch()
    values = {"free_gb": free, "free_pct": 100 * free / usable}
    for moment in (0, rule.hold_s):
        latch.update(rule, {2: line}, values, moment)
    assert bool(latch.level) is raised
    if raised:  # and it lets go by its own margin alone
        latch.update(rule, {2: line}, {**values, metric: line + rule.margin + 1}, 1)
        assert not latch.level


def test_a_service_repaired_by_a_reboot_is_not_called_down_for_the_night(monkeypatch):
    """An alert open when the computer was switched off: critical, "down for 480 min"."""
    shown = {}
    monkeypatch.setattr(
        services, "output", lambda argv: shown["now"] if argv[0] == "systemctl" else ""
    )
    standing = {"services.down:pronis-a": 8 * 3600.0}

    def minutes(now=120, **over):  # 2 min after the start
        shown["now"] = unit("pronis-a", **over)
        readings = Services().read(Context(now=now, standing=standing))
        return next(r.values["down_min"] for r in readings if r.subject == "pronis-a")

    assert minutes() == 0
    assert minutes(ActiveState="failed") == 2  # still down: since the start, not all night
    assert minutes(30, ActiveState="failed") == 1  # and its alert stands from the first read


def test_a_service_is_judged_by_the_memory_it_really_holds(monkeypatch, tmp_path):
    gb = 1024**3
    apart = ("pronis-llama-server", "pronis-scheduler", "pronis-small", "pronis-gone", "pronis-off")
    names = ("pronis-window", *apart[:-1])
    shown = "\n\n".join(unit(name, ControlGroup=f"/app/{name}.service") for name in names)
    shown += "\n\n" + unit("pronis-off", ControlGroup="")
    monkeypatch.setattr(
        services, "output", lambda argv: shown if argv[0] == "systemctl" else ""
    )
    for name in names[:-1]:
        anon = 0 if name == "pronis-small" else 3 * gb
        folder = tmp_path / "sys/fs/cgroup/app" / f"{name}.service"
        folder.mkdir(parents=True)
        (folder / "memory.stat").write_text(
            f"anon {anon}\nfile {9 * gb}\nkernel {gb}\nshmem {gb // 2}\n"
            f"swapcached {gb}\nzswap {gb // 2}\n"
        )
        (folder / "memory.swap.current").write_text(f"{gb // 2}\n")
    values = {r.subject: r.values for r in Services().read(Context(root=tmp_path))}
    assert values["pronis-window"]["held_gb"] == 3.5  # not the 9 GB of files, nor 1.5 GB twice
    for other in apart:  # by design, under 1 GB, or not running
        assert "held_gb" not in values[other]
    (rule,) = (rule for rule in Services.rules if rule.metric == "held_gb")
    assert (rule.warn, rule.critical, rule.hold_s) == (3, 5, 600)


def test_errors_are_counted_per_service(monkeypatch):
    line = '{"_SYSTEMD_USER_UNIT":"%s"}\n'
    printed = line % "pronis-a.service" * 3 + line % "init.scope" + "{}\n"
    asked = []
    monkeypatch.setattr(services, "output", lambda argv: asked.append(argv) or printed)
    assert services.errors()["pronis-a.service"] == 3
    # `-u 'pronis*'` made journalctl take 18 s of processor time.
    assert "-u" not in asked[0]


def test_a_command_that_cannot_answer_is_none():
    assert checks.output(["/nonexistent"]) is None
    assert checks.output(["false"]) is None
    assert checks.output(["sleep", "5"], timeout_s=0.05) is None
    assert checks.output(["echo", "a b; c"]) == "a b; c\n"
