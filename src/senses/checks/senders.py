"""Which programs send what leaves this computer, from the kernel's count on each connection."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
from collections import Counter
from pathlib import Path

from senses.checks import output
from senses.checks.crashes import INSTALLED
from senses.checks.wire import Route

OWN_FOLDERS = "programs in your own folders"
_PID = re.compile(r"users:\(.*?pid=(\d+),fd=")
_SENT = re.compile(r"\sbytes_sent:(\d+)")
#: Scopes and apps are named after whatever was started in them; a service has a name of its own.
_SERVICE = re.compile(r"/user@\d+\.service/.*?([^/]+)\.service(?:/|$)")


class Senders:
    """Bytes each program sent since the last call, or nothing at the first one.

    shortcut: TCP of this person's own programs only, and a connection that opened and closed
    between two calls is missed; the kernel tells more (UDP, the system's own) only to root.
    """

    def __init__(self) -> None:
        self._before: dict[tuple[str, str], int] | None = None

    def __call__(self, root: Path, route: Route) -> Counter[str]:
        shown = output(["ss", "-tinpOH", "state", "established"])
        if shown is None:
            self._before = None
            return Counter()
        near = _not_on_the_line(root, route)
        now: dict[tuple[str, str], int] = {}
        sent: Counter[str] = Counter()
        for line in shown.splitlines():
            fields, pid, count = line.split(), _PID.search(line), _SENT.search(line)
            if len(fields) < 4 or not pid or not count or _stays(fields[3], near):
                continue
            ends = (fields[2], fields[3])
            now[ends] = int(count[1])
            if self._before is not None:
                was = self._before.get(ends, 0)
                # Fewer than before: the same two ends, used again by a new connection.
                moved = now[ends] - was if now[ends] >= was else now[ends]
                if moved:
                    sent[_name(root, pid[1])] += moved
        self._before = now
        return sent


def _not_on_the_line(root: Path, route: Route) -> list[ipaddress.IPv4Network]:
    """The networks right behind another device than the way out: containers, a model box."""
    found = []
    for line in (root / "proc/net/route").read_text().splitlines()[1:]:
        device, to, router, _, _, _, _, mask = line.split()[:8]
        if device != route.device and router == "00000000" and mask != "00000000":
            address, size = (
                socket.inet_ntoa(struct.pack("<L", int(part, 16))) for part in (to, mask)
            )
            found.append(ipaddress.IPv4Network(f"{address}/{size}"))
    return found


def _stays(end: str, near: list[ipaddress.IPv4Network]) -> bool:
    """Whether what goes to this address never reaches the line."""
    host = end.rpartition(":")[0].strip("[]").partition("%")[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_loopback or any(address in network for network in near)


def _name(root: Path, pid: str) -> str:
    """The service it runs in, or an installed program's file name. Anything else could have
    picked its name itself, and a notice never repeats that."""
    process = root / "proc" / pid
    try:
        service = _SERVICE.search((process / "cgroup").read_text())
        if service and not service[1].startswith(("app-", "run-")):
            return service[1]
        path = os.readlink(process / "exe").removesuffix(" (deleted)")
    except OSError:
        return OWN_FOLDERS
    return os.path.basename(path) if path.startswith(INSTALLED) else OWN_FOLDERS
