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
#: And not before one of them has been seen on this many.
LEAST_DAYS = 3
#: A network device that has no hardware addresses to ask for, as a VPN's (linux/if.h).
IFF_NOARP = 0x80


class Route(NamedTuple):
    device: str
    #: "" when the way out has no router of its own, as through a VPN.
    router: str


def default_route(root: Path) -> Route | None:
    """The default route with the lowest metric, or None while there is none."""
    return next(iter(_default_routes(root)), None)


def _default_routes(root: Path) -> list[Route]:
    # shortcut: IPv4 only; follow /proc/net/ipv6_route too once a box without IPv4 turns up.
    try:
        lines = (root / "proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return []
    found = []
    for line in lines:
        device, to, router, flags, _, _, metric, mask = line.split()[:8]
        if to == mask == "00000000" and int(flags, 16) & 1:
            address = socket.inet_ntoa(struct.pack("<L", int(router, 16)))
            found.append((int(metric), Route(device, "" if address == "0.0.0.0" else address)))  # noqa: S104
    return [route for _, route in sorted(found)]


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


def usual_place(root: Path, route: Route | None) -> bool | None:
    """Whether this is the network the computer is on most days, or None while no network leads.
    What is usual was learned there, and says nothing about a phone's hotspot or another home."""
    if route is None:
        return None
    if (place := place_of(root, route)) is None:
        return False  # the router has not answered yet
    file, now = state_path("networks.json"), time.time()
    try:
        read = {
            name: {day: int(times) for day, times in seen.items()}
            for name, seen in json.loads(file.read_text()).items()
        }
    except (OSError, ValueError, TypeError, AttributeError):
        read = {}  # learned again in a few days
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    since = time.strftime("%Y-%m-%d", time.localtime(now - PLACES_DAYS * 86400))
    here_days = read.setdefault(place, {})
    here_days[today] = here_days.get(today, 0) + 1
    read = {
        name: kept
        for name, seen in read.items()
        if (kept := {day: times for day, times in seen.items() if day >= since})
    }
    try:
        settings.save(file, read)
    except OSError:
        pass  # a full disk is the disk check's to tell; counting goes on once it can be written
    router = place.split()[-1]
    routers: dict[str, set[str]] = {}
    for name, seen in read.items():
        routers.setdefault(name.split()[-1], set()).update(seen)
    here = len(routers.pop(router))
    others = max(map(len, routers.values()), default=0)
    if here == others or max(here, others) < LEAST_DAYS:
        return None
    # At home with a VPN is not like home without: the one used for longer is the usual. Told by
    # how often each was read, as a VPN switched on every morning is on as many days as home
    # without it, and not by today, which would favour the one that is on.
    ways = [name for name in read if name.split()[-1] == router]
    before = {name: sum(n for day, n in read[name].items() if day != today) for name in ways}
    return here > others and place == max(ways, key=lambda name: (before[name], -len(name)))


def place_of(root: Path, route: Route) -> str | None:
    """A network's name: its router's hardware address, the same by cable and by Wi-Fi. A VPN is
    named with the network it runs over, or a VPN used every day would hide a hotspot."""
    # shortcut: a VPN that takes the other default route away hides it all the same.
    name = []
    for way in [route, *(other for other in _default_routes(root) if other != route)]:
        if way.router and not _no_hardware(root, way.device):
            hardware = _hardware(root, way)
            return None if hardware is None else " ".join([*name, hardware])
        name.append(way.device)
    return " ".join(name)


def own_devices(root: Path) -> list[str]:
    """The devices with a way out of their own: a VPN's is left out, the one it runs over not."""
    return [
        way.device for way in _default_routes(root)
        if way.router and not _no_hardware(root, way.device)
    ]  # fmt: skip


def _no_hardware(root: Path, device: str) -> bool:
    try:
        return bool(int((root / "sys/class/net" / device / "flags").read_text(), 16) & IFF_NOARP)
    except (OSError, ValueError):
        return False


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
