"""Which way this computer reaches the internet, and what went through it."""

from __future__ import annotations

import json
import socket
import struct
import time
from pathlib import Path
from typing import NamedTuple

from senses import settings
from senses.state import state_path

#: Which network this computer is mostly on is told from this many days.
PLACES_DAYS = 28


class Route(NamedTuple):
    device: str
    #: "" when the way out has no router of its own, as through a VPN.
    router: str


def default_route(root: Path) -> Route | None:
    """The default route with the lowest metric, or None while there is none."""
    # shortcut: IPv4 only; follow /proc/net/ipv6_route too once a box without IPv4 turns up.
    try:
        lines = (root / "proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return None
    found = []
    for line in lines:
        device, to, router, flags, _, _, metric, mask = line.split()[:8]
        if to == mask == "00000000" and int(flags, 16) & 1:
            address = socket.inet_ntoa(struct.pack("<L", int(router, 16)))
            found.append((int(metric), Route(device, "" if address == "0.0.0.0" else address)))  # noqa: S104
    return min(found)[1] if found else None


def only_ipv6(root: Path) -> bool:
    """Whether the way out is one this package does not follow, which is not being offline."""
    try:
        lines = (root / "proc/net/ipv6_route").read_text().splitlines()
    except OSError:
        return False
    routes = [line.split() for line in lines]
    return default_route(root) is None and any(
        r[0] == "0" * 32 and r[1] == "00" and r[4] != "0" * 32 for r in routes
    )


def usual_place(root: Path, route: Route | None) -> bool:
    """Whether this is the network the computer is on most days. What is usual was learned
    there, and says nothing about a phone's hotspot or another home."""
    if route is None:
        return True
    place = route.device
    if route.router:
        if (hardware := _hardware(root, route)) is None:
            return False  # the router has not answered yet
        place = f"{route.device} {hardware}"
    file, now = state_path("networks.json"), time.time()
    try:
        days = {name: set(seen) for name, seen in json.loads(file.read_text()).items()}
    except (OSError, ValueError, TypeError, AttributeError):
        days = {}  # learned again within a day
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    if today not in days.get(place, ()):
        days.setdefault(place, set()).add(today)
        since = time.strftime("%Y-%m-%d", time.localtime(now - PLACES_DAYS * 86400))
        days = {name: {day for day in seen if day > since} for name, seen in days.items()}
        settings.save(file, {name: sorted(seen) for name, seen in days.items() if seen})
    return len(days[place]) == max(len(seen) for seen in days.values())


def _hardware(root: Path, route: Route) -> str | None:
    """The router's hardware address: 192.168.1.1 is a router in half the homes there are."""
    try:
        lines = (root / "proc/net/arp").read_text().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if (fields[0], fields[-1]) == (route.router, route.device) and fields[3].strip("0:"):
            return fields[3]
    return None


def counted(root: Path, device: str) -> tuple[int, int] | None:
    """Bytes (received, sent) by a network device since it came up."""
    folder = root / "sys/class/net" / device / "statistics"
    try:
        return int((folder / "rx_bytes").read_text()), int((folder / "tx_bytes").read_text())
    except (OSError, ValueError):
        return None
