"""Whether programs have the memory they need: what is free, whether they stall waiting for
it, and whether something was closed to make room."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable

from senses.checks import Check, Context, Every, Metric, Reading, Rule, output

KILL_WINDOW_MIN = 10
#: At the start of the message: earlyoom also says "sending SIGTERM when" each time it starts,
#: and a program's own name comes later in the line.
KILL = re.compile(r'"MESSAGE"\s*:\s*"sending SIG[A-Z]+ to process \d')


class Memory(Check):
    id = "memory"
    title = "Memory"
    about = (
        "Available RAM and swap, how much of the last minute every program spent waiting for "
        "memory, and programs closed to free some."
    )
    interval_s = 5.0
    blames = "memory"
    metrics = {
        "free_pct": Metric("RAM available", "%"),
        "swap_free_pct": Metric("Swap free", "%"),
        "stall_pct": Metric("Time stalled", "%"),
        "kills": Metric("Programs closed in 10 min", ""),
    }

    def __init__(self) -> None:
        # A limit set for the older `memory_high` event keeps its meaning here.
        used = os.environ.get("PRONIS_MACHINE_RAM_HIGH_PCT")
        self.rules = (
            Rule(
                "free_pct", "Memory nearly full",
                "{free_pct:.0f}% of RAM and {swap_free_pct:.0f}% of swap left",
                warn=100 - int(used) if used else 15, below=True, margin=5, hold_s=60,
                also=("swap_free_pct", 20),
            ),
            Rule(
                "stall_pct", "Programs are waiting for memory",
                "every program stood still for {stall_pct:.0f}% of the last minute",
                critical=10, margin=5,
            ),
            Rule(
                "kills", "Programs were closed to free memory",
                "{kills:.0f} closed in the last 10 minutes", critical=1,
            ),
        )  # fmt: skip
        self._earlyoom = Every(60, earlyoom_kills)
        self._kernel: list[tuple[float, int]] = []

    def read(self, ctx: Context) -> Iterable[Reading]:
        values: dict[str, float] = {}
        if "ram_pct" in ctx.vitals:
            values["free_pct"] = 100 - ctx.vitals["ram_pct"]
        swap = fields(ctx.root / "proc/meminfo")
        if "SwapTotal:" in swap and "SwapFree:" in swap:
            # No swap at all is none left, which is what the RAM rule has to know.
            total = swap["SwapTotal:"]
            values["swap_free_pct"] = 100 * swap["SwapFree:"] / total if total else 0.0
        if (stall := stalled(ctx.root)) is not None:
            values["stall_pct"] = stall
        counts = [n for n in (self._earlyoom(), self._kernel_kills(ctx)) if n is not None]
        if counts:
            values["kills"] = sum(counts)
        return [Reading(values)] if values else []

    def _kernel_kills(self, ctx: Context) -> int | None:
        total = fields(ctx.root / "proc/vmstat").get("oom_kill")
        if total is None:
            return None
        self._kernel.append((ctx.now, total))
        while ctx.now - self._kernel[0][0] > KILL_WINDOW_MIN * 60:
            self._kernel.pop(0)
        return total - self._kernel[0][1]


def fields(path) -> dict[str, int]:
    """`name number` lines, the shape of /proc/meminfo and /proc/vmstat."""
    out = {}
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return {}
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def stalled(root) -> float | None:
    """The share of the last minute in which no program could run for want of memory."""
    try:
        lines = (root / "proc/pressure/memory").read_text().splitlines()
        full = next(line for line in lines if line.startswith("full "))
        return float(dict(part.split("=") for part in full.split()[1:])["avg60"])
    except (OSError, StopIteration, KeyError, ValueError):
        return None


def earlyoom_kills() -> int | None:
    """Processes earlyoom told to stop in the last ten minutes. Their names are not kept: a
    program picks its own name, and a notice must not repeat what a program chose to say."""
    lines = output(
        ["journalctl", "-u", "earlyoom", "--since", f"-{KILL_WINDOW_MIN}min", "--no-pager",
         "-q", "-o", "json", "--output-fields=MESSAGE"]
    )  # fmt: skip
    return None if lines is None else len(KILL.findall(lines))
