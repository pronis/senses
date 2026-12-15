"""How hot the processor runs, once it has stayed there: a short peak is normal work."""

from __future__ import annotations

import os
from collections.abc import Iterable

from senses.checks import Check, Context, Metric, Reading, Rule


class Heat(Check):
    id = "heat"
    title = "Heat"
    about = "The processor's temperature and load. The NVIDIA card is not read: asking wakes it."
    interval_s = 5.0
    blames = "cpu"
    metrics = {
        "cpu_c": Metric("Processor", "°C"),
        "cpu_pct": Metric("Processor load", "%"),
    }

    def __init__(self) -> None:
        warn = int(os.environ.get("PRONIS_MACHINE_CPU_HOT_C", 90))
        self.rules = (
            Rule(
                "cpu_c", "The processor is running hot",
                "{cpu_c:.0f} °C, and it has stayed high for over 2 minutes",
                warn=warn, critical=max(95, warn + 5), margin=5, hold_s=120,
            ),
        )  # fmt: skip

    def read(self, ctx: Context) -> Iterable[Reading]:
        names = {"cpu_c": "cpu_temp_c", "cpu_pct": "cpu_pct"}
        values = {ours: ctx.vitals[name] for ours, name in names.items() if name in ctx.vitals}
        return [Reading(values)] if values else []
