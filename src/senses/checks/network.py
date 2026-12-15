"""How good the way to the internet is: to the router and past it, so a fault has an address."""

from __future__ import annotations

import os
import re
import socket
import statistics
import subprocess
import time
from collections import deque
from collections.abc import Iterable
from pathlib import Path

from senses.checks import Check, Context, Metric, Reading, Rule, output
from senses.checks.wire import Route, default_route, only_ipv6, usual_place

#: Cloudflare's resolver: it answers from a data centre near most people.
OUTSIDE = "1.1.1.1"
PINGS = 10
#: Every figure is over this many minutes, so one lost packet or slow answer is not a fault.
WINDOW = 10
#: One bad minute stays in the figure for the whole window, so lost packets have to outlast it.
LOST_S = WINDOW * 60 + 60
#: A connection this idle says nothing about how much is sent again.
LEAST_SENT = 1000
TIMES = "× usual"


class Network(Check):
    id = "network"
    title = "Network quality"
    about = (
        "Delay and lost packets to your router and to one address on the internet, over the last "
        "10 minutes, and the speed of the link."
    )
    timeout_s = 30.0
    metrics = {
        "delay_ms": Metric("Delay to the internet", "ms"),
        "jitter_ms": Metric("Delay varies by", "ms"),
        "loss_pct": Metric("Lost packets, internet", "%"),
        "router_ms": Metric("Delay to your router", "ms"),
        "router_loss_pct": Metric("Lost packets, router", "%"),
        "again_pct": Metric("Sent again", "%"),
        "link_mbps": Metric("Cable link", "Mbit/s"),
        "wifi_pct": Metric("Wi-Fi signal", "%"),
        "delay_x": Metric("Delay to the internet", TIMES, keep=False),
        "router_x": Metric("Delay to your router", TIMES, keep=False),
        "link_x": Metric("Cable link", TIMES, keep=False),
        "router_up": Metric("Connected to your router", "yes/no", keep=False),
        "online": Metric("Connected to the internet", "yes/no", keep=False),
    }
    # One alert between them. The nearest fault comes first and gives it its title: a router
    # that does not answer also cuts off the internet.
    rules = (
        Rule(
            "router_up", "This computer lost its network",
            "Your router does not answer: look at the cable, the Wi-Fi or the router itself",
            critical=0, below=True, hold_s=120,
        ),
        Rule(
            "online", "The internet connection is down", "Nothing on the internet answers",
            critical=0, below=True, hold_s=120,
        ),
        Rule(
            "router_loss_pct", "Your own network loses packets",
            "{router_loss_pct:.0f}% is lost between this computer and your router",
            warn=3, margin=1, hold_s=LOST_S,
        ),
        Rule(
            "router_x", "Your own network is slow",
            "Your router takes {router_ms:.0f} ms to answer, {router_x:.0f} times the usual",
            warn=3, margin=0.5, hold_s=300, also=("router_ms", 20),
        ),
        Rule(
            "link_x", "The cable link is slower than usual",
            "The cable runs at {link_mbps:.0f} Mbit/s, {link_x:.1f} times the usual: look at the "
            "cable and its plugs",
            warn=0.5, below=True, hold_s=300,
        ),
        Rule(
            "wifi_pct", "The Wi-Fi signal is weak", "The Wi-Fi signal is at {wifi_pct:.0f}%",
            warn=25, below=True, margin=5, hold_s=300,
        ),
        Rule(
            "loss_pct", "The internet connection loses packets",
            "{loss_pct:.0f}% is lost on the way to the internet",
            warn=3, margin=1, hold_s=LOST_S,
        ),
        Rule(
            "delay_x", "The internet connection is slow to answer",
            "The internet takes {delay_ms:.0f} ms to answer, {delay_x:.0f} times the usual",
            warn=3, margin=0.5, hold_s=300, also=("delay_ms", 40),
        ),
        Rule(
            "delay_ms", "The internet connection is slow to answer",
            "The internet takes {delay_ms:.0f} ms to answer",
            warn=150, margin=20, hold_s=300,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._outside = os.environ.get("PRONIS_SENSES_OUTSIDE") or OUTSIDE
        self._route: Route | None = None
        self._router_answers = False
        self._forget()

    def _forget(self) -> None:
        self._near: deque[Answer] = deque(maxlen=WINDOW)
        self._far: deque[Answer] = deque(maxlen=WINDOW)
        self._sent: deque[tuple[int, int]] = deque(maxlen=WINDOW + 1)

    def read(self, ctx: Context) -> Iterable[Reading]:
        if only_ipv6(ctx.root):
            raise RuntimeError("a connection with IPv6 only is not read yet")
        route = default_route(ctx.root)
        if route != self._route:  # another cable or Wi-Fi: its figures are its own
            if route:
                self._route, self._router_answers = route, False
            self._forget()
        near = ping(route.router) if route and route.router else None
        far = ping(self._outside) if route else None
        online = bool(far and far.came)
        if route and not online:
            # Some networks drop pings and carry everything else.
            far, online = None, connects(self._outside)
        values: dict[str, float] = {"online": int(online)}
        self._router_answers |= bool(near and near.came)
        if online or not route:
            values["router_up"] = int(bool(route))
        elif self._router_answers:  # else it may be one that never answers a ping
            values["router_up"] = int(bool(near and near.came))

        # A minute with no answer at all is an outage and is told as one; counted here, it would
        # still read as lost packets ten minutes after the connection came back.
        if near and near.came:
            self._near.append(near)
        if far and far.came:
            self._far.append(far)
        if near and near.came:
            values["router_ms"] = statistics.median(a.ms for a in self._near)
            values["router_loss_pct"] = lost(self._near)
        if far and far.came:
            values["delay_ms"] = statistics.median(a.ms for a in self._far)
            values["jitter_ms"] = statistics.median(a.spread_ms for a in self._far)
            values["loss_pct"] = lost(self._far)
        here = usual_place(ctx.root, route)
        if here:
            self._against_usual(values, ctx)
        if (again := self._sent_again(ctx.root)) is not None:
            values["again_pct"] = again
        if route:
            values |= link(ctx.root, route.device)
        if here and "link_mbps" in values:
            before = ctx.past("link_mbps", "", 14 * 24)
            if before and before[-1][0] - before[0][0] > 86400:
                usual = statistics.median(value for _, value in before)
                values["link_x"] = values["link_mbps"] / usual
        # What another network is like would become part of what is usual on this one.
        return [Reading(values, fresh=here is not False)]

    @staticmethod
    def _against_usual(values: dict[str, float], ctx: Context) -> None:
        for metric, times in (("delay_ms", "delay_x"), ("router_ms", "router_x")):
            usual = ctx.usual(metric, "") if metric in values else None
            if usual:
                values[times] = values[metric] / usual

    def _sent_again(self, root: Path) -> float | None:
        """The share of this computer's TCP packets that had to be sent a second time."""
        try:
            names, numbers = (
                line.split()[1:]
                for line in (root / "proc/net/snmp").read_text().splitlines()
                if line.startswith("Tcp:")
            )
            tcp = dict(zip(names, numbers, strict=True))
            self._sent.append((int(tcp["RetransSegs"]), int(tcp["OutSegs"])))
        except (OSError, ValueError, KeyError):
            return None
        (again, sent), (again_now, sent_now) = self._sent[0], self._sent[-1]
        if sent_now - sent < LEAST_SENT:
            return None
        return 100 * max(0, again_now - again) / (sent_now - sent)


class Answer:
    """What came back of one run of pings."""

    def __init__(self, sent: int, came: int, ms: float = 0.0, spread_ms: float = 0.0) -> None:
        self.sent, self.came, self.ms, self.spread_ms = sent, came, ms, spread_ms


def lost(answers: Iterable[Answer]) -> float:
    answers = list(answers)
    sent = sum(answer.sent for answer in answers)
    return 100 * (sent - sum(answer.came for answer in answers)) / sent


def ping(address: str) -> Answer | None:
    """Ten packets over two seconds, or None when this computer cannot ping."""
    argv = ["ping", "-n", "-q", "-c", str(PINGS), "-i", "0.2", "-W", "1", address]
    try:
        # Not `output`: ping ends in an error when nothing answers, which is an answer here.
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL,
            env={**os.environ, "LC_ALL": "C"},
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return None
    return pinged(done.stdout)


def pinged(printed: str) -> Answer | None:
    count = re.search(r"(\d+) packets transmitted, (\d+) received", printed)
    if not count or not int(count[1]):
        return None
    sent, came = int(count[1]), int(count[2])
    times = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", printed)
    return Answer(sent, came, float(times[1]), float(times[2])) if times else Answer(sent, 0)


def connects(address: str) -> bool:
    for wait in (0, 1):
        time.sleep(wait)
        try:
            socket.create_connection((address, 443), timeout=3).close()
            return True
        except OSError:
            continue
    return False


def link(root: Path, device: str) -> dict[str, float]:
    folder = root / "sys/class/net" / device
    if (folder / "wireless").is_dir():
        said = output(["iw", "dev", device, "link"])
        signal = re.search(r"signal: (-?\d+) dBm", said or "")
        # -50 dBm is as good as it gets and -100 is nothing: the scale other systems show too.
        return {"wifi_pct": max(0, min(100, 2 * (int(signal[1]) + 100)))} if signal else {}
    try:
        speed = int((folder / "speed").read_text())
    except (OSError, ValueError):
        return {}
    return {"link_mbps": speed} if speed > 0 and (folder / "device").exists() else {}
