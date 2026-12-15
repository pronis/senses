"""How much this computer sends and receives, against what is usual at this hour."""

from __future__ import annotations

from collections.abc import Iterable

from senses.checks import Check, Context, Metric, Reading, Rule
from senses.checks.network import TIMES
from senses.checks.wire import counted, default_route, only_ipv6

#: A Mysterium node carries other people's traffic through network devices of its own, one per
#: visitor. The kernel counts what passes each as it happens.
VISITORS = "myst*"
#: Usual is never taken for less than this, or the first web page at a quiet hour is 100 times it.
LEAST_USUAL = 0.1


class Traffic(Check):
    id = "traffic"
    title = "Network use"
    about = (
        "What this computer receives and sends. What a Mysterium node passes on for others is "
        "taken out and shown apart."
    )
    learns = True
    metrics = {
        "down_mbps": Metric("Receiving", "Mbit/s"),
        "up_mbps": Metric("Sending", "Mbit/s"),
        "visitors_mbps": Metric("Passed on by Mysterium", "Mbit/s"),
        "down_x": Metric("Receiving", TIMES, keep=False),
        "up_x": Metric("Sending", TIMES, keep=False),
    }
    rules = (
        Rule(
            "up_x", "This computer is sending far more than usual",
            "It has sent {up_mbps:.0f} Mbit/s for half an hour, {up_x:.0f} times what is usual at "
            "this time",
            warn=10, margin=3, hold_s=1800, also=("up_mbps", 3), alert="up",
        ),
        Rule(
            "down_x", "This computer is receiving far more than usual",
            "It has received {down_mbps:.0f} Mbit/s for half an hour, {down_x:.0f} times what is "
            "usual at this time",
            warn=10, margin=3, hold_s=1800, also=("down_mbps", 20), alert="down",
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._before: tuple[float, str, dict[str, tuple[int, int]]] | None = None

    def read(self, ctx: Context) -> Iterable[Reading]:
        if only_ipv6(ctx.root):
            raise RuntimeError("a connection with IPv6 only is not read yet")
        route = default_route(ctx.root)
        if route is None:
            self._before = None
            return [Reading({"down_mbps": 0.0, "up_mbps": 0.0})]
        visitors = [path.name for path in (ctx.root / "sys/class/net").glob(VISITORS)]
        counts = {
            name: count for name in (route.device, *visitors) if (count := counted(ctx.root, name))
        }
        before, self._before = self._before, (ctx.now, route.device, counts)
        # The first reading has nothing to be compared with, and one after a change of cable
        # or a device that started again at zero would be nonsense.
        if before is None or before[1] != route.device or ctx.now <= before[0]:
            return [Reading({})]
        seconds, was = ctx.now - before[0], before[2]
        if route.device not in counts or route.device not in was:
            return [Reading({})]
        (came, went), (came_then, went_then) = counts[route.device], was[route.device]
        moved = (came - came_then, went - went_then)
        if min(moved) < 0:
            return [Reading({})]
        # What a visitor receives came in over the same line first, and what they send leaves
        # over it again: each byte is on the line once in each direction.
        passed = sum(
            max(0, sum(counts[name]) - sum(was.get(name, (0, 0)))) for name in visitors
            if name in counts
        )  # fmt: skip
        down, up = (max(0, bytes_ - passed) * 8e-6 / seconds for bytes_ in moved)
        values = {"down_mbps": down, "up_mbps": up}
        if visitors:
            values["visitors_mbps"] = passed * 8e-6 / seconds
        for metric, times in (("down_mbps", "down_x"), ("up_mbps", "up_x")):
            usual = ctx.usual(metric, "")
            if usual is not None:
                values[times] = values[metric] / max(usual, LEAST_USUAL)
        return [Reading(values)]
