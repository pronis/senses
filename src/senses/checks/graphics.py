"""The graphics chips: how busy they are, and how hot an NVIDIA card runs.

Asking an NVIDIA card anything wakes it, and it sleeps again about 20 s later (measured on an
RTX 4050 laptop, 2026-12-15). So a sleeping card is left alone, and one that is awake is asked
once a minute, which leaves it the time to fall asleep.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from senses.checks import Check, Context, Metric, Reading, Rule, output

NVIDIA, INTEL = "0x10de", "0x8086"
#: Milliseconds an Intel chip spent asleep: the i915 driver's file, then the newer xe driver's.
IDLE = ("gt/gt0/rc6_residency_ms", "device/tile0/gt0/gtidle/idle_residency_ms")
ASK = "temperature.gpu,utilization.gpu,memory.used,memory.total"


class Graphics(Check):
    id = "graphics"
    title = "Graphics"
    about = (
        "How busy the graphics chips are, and the NVIDIA card's temperature and memory. A card "
        "that is asleep is not woken to ask."
    )
    learns = True
    metrics = {
        "busy_pct": Metric("Busy", "%"),
        "card_c": Metric("Temperature", "°C"),
        "memory_pct": Metric("Graphics memory used", "%"),
        "awake": Metric("Awake", "yes/no", keep=False),
    }
    rules = (
        Rule(
            "card_c", "The graphics card is running hot",
            "{card_c:.0f} °C, and it has stayed high for over 2 minutes",
            warn=87, critical=93, margin=5, hold_s=120,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._asleep: dict[str, tuple[float, int]] = {}

    def read(self, ctx: Context) -> Iterable[Reading]:
        readings = []
        for card in sorted((ctx.root / "sys/class/drm").glob("card[0-9]")):
            if text(card / "device/vendor") == INTEL:
                readings += self._intel(card, ctx.now)
        if any(
            text(device / "vendor") == NVIDIA and text(device / "class").startswith("0x03")
            for device in (ctx.root / "sys/bus/pci/devices").glob("*")
        ):
            readings += nvidia(ctx.root, ctx.standing)
        return readings

    def _intel(self, card: Path, now: float) -> list[Reading]:
        slept = next((int(found) for name in IDLE if (found := text(card / name))), None)
        if slept is None:
            return []
        before = self._asleep.get(card.name)
        self._asleep[card.name] = (now, slept)
        if before is None or now <= before[0] or slept < before[1]:
            return [Reading({}, subject="Intel")]  # the first figure comes with the next reading
        share = (slept - before[1]) / 1000 / (now - before[0])
        return [Reading({"busy_pct": 100 * (1 - min(1, share))}, subject="Intel")]


def nvidia(root: Path, standing: Iterable[str] = ()) -> list[Reading]:
    files = sorted((root / "proc/driver/nvidia/gpus").glob("*/power"))
    if not files and standing:  # its driver is gone, and an alert ends only on an answer
        return [Reading({}, subject="NVIDIA")]
    readings = []  # none without a driver of NVIDIA's own: no card to name
    for number, file in enumerate(files, 1):
        name = "NVIDIA" if len(files) == 1 else f"NVIDIA {number}"
        if "Active" not in memory(text(file)):
            readings.append(Reading({"busy_pct": 0.0, "awake": 0}, subject=name))
            continue
        # By its place on the bus: without one, every card is asked, the sleeping ones too.
        said = output(["nvidia-smi", "-i", file.parent.name, f"--query-gpu={ASK}",
                       "--format=csv,noheader,nounits"])  # fmt: skip
        numbers = [figure(part) for part in (said or "").strip().split(",")]
        if len(numbers) != 4:
            continue
        celsius, busy, used, total = numbers
        values = {
            "card_c": celsius, "busy_pct": busy,
            "memory_pct": 100 * used / total if used is not None and total else None,
            "awake": 1,
        }  # fmt: skip
        readings.append(Reading(
            {metric: value for metric, value in values.items() if value is not None}, subject=name,
        ))  # fmt: skip
    return readings


def memory(state: str) -> str:
    return next((line for line in state.splitlines() if line.startswith("Video Memory:")), "")


def figure(part: str) -> float | None:
    """`[N/A]` and the like are numbers the card does not give."""
    try:
        return float(part)
    except ValueError:
        return None


def text(file: Path) -> str:
    try:
        return file.read_text().strip()
    except OSError:
        return ""
