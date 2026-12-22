"""Machine adapter: the box's own vitals (what polybar shows) read from sysfs and
/proc every few seconds, pushed through the ingest door on :18702 only when one
crosses a line.

The current readings go to the `machine` context file on every poll. Events are
edges, not ticks: the CPU running hot or cooling back, memory filling or freeing,
the battery running low, the box going onto battery or mains, the NVIDIA card
waking or sleeping. Each alarm clears only past a margin below its line, so a
reading hovering at the threshold does not flap.

The same readings feed the health checks (`senses.health`), which run beside this poll and
keep their own history and alerts.

House rule + PRD R12: a reading the box does not offer (no battery, no NVIDIA
card, the RAPL counter root-only) is left out, never estimated. The GPU's
temperature is not read: nvidia-smi wakes the card, sysfs `runtime_status` does not.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from senses import checks, context_files
from senses.health import Runner
from senses.history import History

SOURCE = "machine"
DEFAULT_POLL_S = 5.0
CLEAR_MARGIN = 10  # an alarm clears this far under its line (°C or %)

# Below the default REACT band (0.65): a machine edge is recorded and shown, it
# does not wake the agent.
URGENCY = {
    "cpu_hot": 0.6, "battery_low": 0.6, "memory_high": 0.5,
    "on_battery": 0.4, "on_mains": 0.3,
    "cpu_cooled": 0.2, "memory_ok": 0.2, "gpu_awake": 0.2, "gpu_asleep": 0.2,
}

REQUEST_TIMEOUT_S = 5.0
#: notify.py waits up to 6 s for the cockpit, then falls back to the desktop.
NOTICE_TIMEOUT_S = 20.0

log = logging.getLogger("adapters.machine")


def _post_event(
    ingest_url: str, token: str, kind: str, payload: dict[str, Any], urgency: float, source: str
) -> None:
    # Its own copy: this adapter is core and must not import the optional Desktop senses addon.
    body = json.dumps(
        {"source": source, "kind": kind, "payload": payload, "urgency": urgency}
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{ingest_url.rstrip('/')}/v1/senses/event",
        data=body,
        method="POST",
        headers={"content-type": "application/json", "x-pronis-token": token},
    )
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_S) as resp:
            resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        log.warning("ingest door unreachable, dropping %s event: %s", kind, exc)


@dataclass(frozen=True)
class Limits:
    cpu_hot_c: int = 90
    ram_high_pct: int = 90
    battery_low_pct: int = 15

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Limits:
        e: Mapping[str, str] = os.environ if env is None else env
        return cls(
            cpu_hot_c=int(e.get("PRONIS_MACHINE_CPU_HOT_C", cls.cpu_hot_c)),
            ram_high_pct=int(e.get("PRONIS_MACHINE_RAM_HIGH_PCT", cls.ram_high_pct)),
            battery_low_pct=int(
                e.get("PRONIS_MACHINE_BATTERY_LOW_PCT", cls.battery_low_pct)
            ),
        )


@dataclass
class MachineState:
    """The previous poll's counters (CPU %, mains power are deltas), its readings,
    and which alarms are raised."""

    cpu: tuple[int, int] | None = None
    energy: tuple[int, float] | None = None
    last: dict[str, Any] = field(default_factory=dict)
    raised: set[str] = field(default_factory=set)


def _text(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _int(path: Path) -> int | None:
    raw = _text(path)
    try:
        return int(raw) if raw is not None else None
    except ValueError:
        return None


def read(root: Path, state: MachineState, now: float) -> dict[str, Any]:
    """One poll of the box's vitals; `root` is `/` except under test."""
    out: dict[str, Any] = {}
    sys_ = root / "sys"
    for zone in sorted((sys_ / "class/thermal").glob("thermal_zone*")):
        if _text(zone / "type") == "x86_pkg_temp" and (milli := _int(zone / "temp")) is not None:
            out["cpu_temp_c"] = round(milli / 1000)
            break

    stat = (_text(root / "proc/stat") or "").splitlines()
    if stat and stat[0].startswith("cpu "):
        ticks = [int(x) for x in stat[0].split()[1:]]
        cpu = (ticks[3] + ticks[4], sum(ticks))  # idle + iowait, total
        if state.cpu and cpu[1] > state.cpu[1]:
            idle, total = cpu[0] - state.cpu[0], cpu[1] - state.cpu[1]
            out["cpu_pct"] = round(100 * (1 - idle / total))
        state.cpu = cpu

    mem = {}
    for line in (_text(root / "proc/meminfo") or "").splitlines():
        key, _, rest = line.partition(":")
        mem[key] = int(rest.split()[0]) if rest.split() else 0
    if mem.get("MemTotal") and "MemAvailable" in mem:
        out["ram_pct"] = round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]))

    battery = None
    for supply in sorted((sys_ / "class/power_supply").glob("*")):
        kind = _text(supply / "type")
        if kind == "Mains" and _int(supply / "online") is not None:
            out["on_mains"] = out.get("on_mains", False) or _int(supply / "online") == 1
        # A mouse or headset battery says scope=Device; the laptop's has no scope.
        elif kind == "Battery" and battery is None and _text(supply / "scope") != "Device":
            battery = supply
    if battery is not None:
        if (pct := _int(battery / "capacity")) is not None:
            out["battery_pct"] = pct
        out["battery"] = _text(battery / "status") or "Unknown"

    if out.get("battery") == "Discharging" and battery is not None:
        watts = _int(battery / "power_now")
        if watts is None:
            volts, amps = _int(battery / "voltage_now"), _int(battery / "current_now")
            watts = volts * amps // 10**6 if volts is not None and amps is not None else None
        if watts is not None:
            out["power_w"] = round(watts / 1e6, 1)
    else:
        # On mains the gauge reads 0; the psys RAPL domain meters the platform.
        psys = sys_ / "class/powercap/intel-rapl:1"
        energy = _int(psys / "energy_uj")
        if energy is not None:
            if state.energy and now > state.energy[1]:
                delta = energy - state.energy[0]
                if delta < 0:
                    delta += _int(psys / "max_energy_range_uj") or 0
                out["power_w"] = round(delta / 1e6 / (now - state.energy[1]), 1)
            state.energy = (energy, now)

    for dev in sorted((sys_ / "bus/pci/drivers/nvidia").glob("0000:*")):
        if (status := _text(dev / "power/runtime_status")) is not None:
            out["gpu_awake"] = status == "active"
        break
    return out


def _latch(raised: set[str], name: str, value: Any, on_at: int, below: bool = False) -> str | None:
    """Raise `name` when `value` reaches `on_at` (or falls to it, `below`), clear it
    `CLEAR_MARGIN` back; the edge's state name, or None when nothing changed."""
    if value is None:
        return None
    sign = -1 if below else 1
    if name not in raised and sign * value >= sign * on_at:
        raised.add(name)
        return "on"
    if name in raised and sign * value < sign * (on_at - sign * CLEAR_MARGIN):
        raised.discard(name)
        return "off"
    return None


def edges(prev: dict[str, Any], cur: dict[str, Any], raised: set[str], limits: Limits) -> list[str]:
    """The event kinds this poll crossed into, in a fixed order."""
    kinds = []
    for name, value, line, cleared in (
        ("cpu_hot", cur.get("cpu_temp_c"), limits.cpu_hot_c, "cpu_cooled"),
        ("memory_high", cur.get("ram_pct"), limits.ram_high_pct, "memory_ok"),
    ):
        edge = _latch(raised, name, value, line)
        if edge:
            kinds.append(name if edge == "on" else cleared)
    # Low only counts while draining; plugging in clears it without an event.
    level = cur.get("battery_pct") if cur.get("battery") == "Discharging" else None
    if level is None:
        raised.discard("battery_low")
    elif _latch(raised, "battery_low", level, limits.battery_low_pct, below=True) == "on":
        kinds.append("battery_low")
    if "on_mains" in prev and "on_mains" in cur and prev["on_mains"] != cur["on_mains"]:
        kinds.append("on_mains" if cur["on_mains"] else "on_battery")
    if "gpu_awake" in prev and "gpu_awake" in cur and prev["gpu_awake"] != cur["gpu_awake"]:
        kinds.append("gpu_awake" if cur["gpu_awake"] else "gpu_asleep")
    return kinds


def poll_once(
    root: Path,
    ingest_url: str,
    token: str,
    state: MachineState,
    limits: Limits,
    now: float | None = None,
    context_env: dict[str, str] | None = None,
) -> list[str]:
    cur = read(root, state, time.monotonic() if now is None else now)
    kinds = edges(state.last, cur, state.raised, limits)
    for kind in kinds:
        _post_event(ingest_url, token, kind, cur, URGENCY[kind], source=SOURCE)
    state.last = cur
    context_files.write_state_safe("machine", cur, context_env)
    return kinds


def run(poll_s: float = DEFAULT_POLL_S) -> None:
    from senses.auth import SENSES
    from senses.config import Config, token_for

    config = Config.from_env()
    ingest_url = f"http://{config.host}:{config.port}"
    limits = Limits.from_env()
    state = MachineState()
    health = Health(config)
    log.info("machine polling every %ss, %s -> %s/v1/senses/event", poll_s, limits, ingest_url)
    while True:
        poll_once(Path("/"), ingest_url, token_for(config.tokens, SENSES), state, limits)
        health.tick(state.last)
        time.sleep(poll_s)


def notice(program: tuple[str, ...], alert: Mapping[str, Any]) -> bool:
    """One alert on the screen, through the composition's own sender. `ref` gives a later
    notice of the same alert the same row; the `health:` in `key` is what the cockpit reads to
    open it as an alert. Run and waited for: whether it went out decides if it is tried again."""
    name = f"health:{alert['key']}"
    urgency = "critical" if alert["level"] >= checks.CRITICAL else "normal"
    argv = [*program, f"--title={alert['title']}", f"--body={alert['text']}",
            f"--urgency={urgency}", f"--key={name}", f"--ref={name}"]  # fmt: skip
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=NOTICE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("notice for %s not sent: %s", alert["key"], exc)
        return False
    if done.returncode:
        log.warning("notice for %s not sent: %s", alert["key"], done.stderr.strip()[-300:])
    return done.returncode == 0


def say(program: tuple[str, ...], title: str, body: str, quiet: bool = False) -> bool:
    """One line a check tells by itself (someone signing in), through the same sender as an
    alert. `quiet` leaves it at its Activity row, with no popup. Whether it went out decides if
    the check tries again."""
    argv = [*program, f"--title={title}", f"--body={body}", "--urgency=normal"]
    if quiet:
        argv.append("--quiet")
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=NOTICE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("line not sent: %s", exc)
        return False
    if done.returncode:
        log.warning("line not sent: %s", done.stderr.strip()[-300:])
    return done.returncode == 0


class Health:
    """The checks' runner, opened when it can be and never in the way of the vitals: a fault
    in it is logged and tried again, and the poll goes on."""

    RETRY_S = 60.0

    def __init__(self, config: Any) -> None:
        self._config = config
        self._runner: Runner | None = None
        self._retry_at = float("-inf")
        self._adrift, self._file_at = False, 0.0

    def _open(self) -> Runner:
        """On the history file, or in memory until it opens: a disk too full for the file is
        the one thing that must not go untold."""
        # shortcut: what the person waved away is not known until the file opens, so after a
        # start on a full disk an alert can be told once more; read it apart if that annoys.
        program = self._config.notify
        runner = partial(Runner, [*checks.core(), *checks.added(self._config.checks)],
                         settings_file=Path(self._config.settings_path),
                         notify=partial(notice, program) if program else None,
                         say=partial(say, program) if program else None)  # fmt: skip
        try:
            opened = runner(history=History(self._config.health_path))
            self._adrift = False
        except (OSError, sqlite3.Error) as exc:
            log.warning("health history cannot be opened, kept in memory until it can: %s", exc)
            opened = runner(history=History(":memory:"))
            self._adrift, self._file_at = True, time.monotonic() + self.RETRY_S
        return opened

    def tick(self, vitals: dict[str, Any]) -> None:
        if time.monotonic() < self._retry_at:
            return
        try:
            if self._runner is None:
                self._runner = self._open()
            elif self._adrift and time.monotonic() >= self._file_at:
                self._file_at = time.monotonic() + self.RETRY_S
                with suppress(OSError, sqlite3.Error):
                    self._runner.move(History(self._config.health_path))
                    self._adrift = False
            self._runner.tick(vitals)
        except Exception as exc:  # noqa: BLE001 - see the class
            log.warning("health checks stopped, trying again in a minute: %s", exc,
                        exc_info=not isinstance(exc, (OSError, sqlite3.Error)))  # fmt: skip
            self._runner = None
            self._retry_at = time.monotonic() + self.RETRY_S


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        run()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
