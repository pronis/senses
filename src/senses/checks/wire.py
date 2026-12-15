"""Which way this computer reaches the internet, and what went through it."""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import NamedTuple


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


def counted(root: Path, device: str) -> tuple[int, int] | None:
    """Bytes (received, sent) by a network device since it came up."""
    folder = root / "sys/class/net" / device / "statistics"
    try:
        return int((folder / "rx_bytes").read_text()), int((folder / "tx_bytes").read_text())
    except (OSError, ValueError):
        return None
