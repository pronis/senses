"""The browser door: Caddy and the sign-in proxy running, the certificate, the domain's address,
and what the site turned away, as counts only.

It reads nothing about a visitor. Refused requests come from the door's own `refused.log` and
sign-ins from the sign-in proxy's journal; both are reduced to numbers here, and an address or an
email never leaves this module.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from senses.checks import Check, Context, Every, Metric, Reading, Rule, output
from senses.checks.services import units

UNITS = ("pronis-web.service", "pronis-web-auth.service")
#: Cloudflare, the outside party the network checks already use, says which address it sees.
TRACE = "https://1.1.1.1/cdn-cgi/trace"
REASONS = ("country", "blocklist", "rate", "probe")
HOUR_S, BURST_S = 3600.0, 600.0
#: Ten times a usual of nothing is still nothing, so the usual counts as this many an hour.
LEAST_USUAL = 1.0
#: While no usual is learned for the hour (the first day, or an hour the box was never on), a
#: figure counts against this many an hour, so the line at ten times the usual is 200 an hour.
FALLBACK_USUAL = 20.0
#: Probes are counted apart from the other refusals: any public address is scanned every day,
#: so they would swamp the usual of what the site itself turned away.
GUARDS = ("country", "blocklist", "rate")
DOMAIN = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")
#: oauth2-proxy's auth log: `<client> - <id> - <user> [<date time>] [<status>] <message>`, anchored
#: to the line's start; a session cut for a login no longer listed is not a sign-in that failed.
SIGN_IN = re.compile(
    r"^\S+ - \S* - .* \[\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\] "
    r"\[(AuthSuccess|AuthFailure)\] (?!Invalid authorization via session)",
    re.M,
)


class Web(Check):
    id = "web"
    title = "Web door"
    about = (
        "Whether the site's two services run, the certificate's days left, whether the domain "
        "points at this connection, and how many requests were turned away or signed in."
    )
    learns = True
    metrics = {
        "site_on": Metric("The site is switched on", "yes/no", keep=False),
        "caddy_up": Metric("Web server running", "yes/no", keep=False),
        "auth_up": Metric("Sign-in service running", "yes/no", keep=False),
        "cert_days": Metric("Certificate days left", "days"),
        "dns_ok": Metric("Domain points here", "yes/no", keep=False),
        "refused_h": Metric("Turned away in an hour, probes aside", ""),
        "refused_country_h": Metric("Turned away, other country", ""),
        "refused_blocklist_h": Metric("Turned away, blocklist", ""),
        "refused_rate_h": Metric("Turned away, too many requests", ""),
        "refused_probe_h": Metric("Turned away, scanner probe", ""),
        "refused_x": Metric("Turned away", "× usual", keep=False),
        "probe_x": Metric("Scanner probes", "× usual", keep=False),
        "burst_429": Metric("Most 429s from one address in 10 minutes", "", keep=False),
        "signins_day": Metric("Signed in today", "", daily=True),
        "failed_day": Metric("Failed sign-ins today", "", daily=True),
    }
    rules = (
        Rule(
            "cert_days", "The web site's certificate is about to expire",
            "The certificate has {cert_days:.0f} days left and was not renewed",
            warn=14, critical=3, below=True, margin=1, alert="cert", remind_s=24 * 3600,
        ),
        Rule(
            "dns_ok", "The domain points somewhere else",
            "The domain's address is not the one this connection has: look at the DNS record",
            critical=0, below=True, hold_s=600, alert="dns",
        ),
        Rule(
            "refused_x", "The web site turns away far more than usual",
            "{refused_h:.0f} requests were turned away in an hour, {refused_x:.0f} times the usual",
            warn=10, margin=3, hold_s=600, also=("refused_h", 20), alert="refused",
        ),
        Rule(
            "burst_429", "One address is flooding the web site",
            "One address was answered 429 {burst_429:.0f} times in 10 minutes",
            warn=100, margin=20, alert="burst",
        ),
        Rule(
            "probe_x", "Someone is probing the web site far more than usual",
            "{refused_probe_h:.0f} scanner probes in an hour were answered 404 before sign-in, "
            "{probe_x:.0f} times the usual",
            warn=10, margin=3, hold_s=600, also=("refused_probe_h", 200), alert="probe",
        ),
        Rule(
            "failed_day", "Sign-ins to the web site are failing",
            "{failed_day:.0f} sign-ins failed today",
            warn=5, margin=1, alert="signin", remind_s=24 * 3600,
        ),
    )  # fmt: skip

    def __init__(self) -> None:
        self._address = Every(300, public_address)
        self._signins = Every(120, sign_ins)
        # getaddrinfo takes no timeout: a resolver that hangs holds up one pass in five minutes
        self._domain = ""
        self._found_at = Every(300, lambda: addresses(self._domain))

    def read(self, ctx: Context) -> Iterable[Reading]:
        site = _site()
        if not site or site.get("on") is not True:
            return [Reading({"site_on": 0})]
        values: dict[str, float] = {"site_on": 1}
        domain = site.get("domain")
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            raise ValueError("web.json has no usable domain")
        shown = output(["systemctl", "--user", "show", *UNITS, "-p", "Id,ActiveState,Environment"])
        found = units(shown) if shown else []
        by_name = {unit["Id"]: unit for unit in found}
        if shown is not None:
            up = [by_name.get(name, {}).get("ActiveState") == "active" for name in UNITS]
            # A stopped unit is alerted by the services check, which watches every pronis unit.
            values |= {"caddy_up": int(up[0]), "auth_up": int(up[1])}
        values |= self._certificate(domain, by_name.get(UNITS[0], {}))
        mine = self._address()
        self._domain = domain
        found_at = self._found_at()
        if mine and found_at:
            values["dns_ok"] = int(mine in found_at)
        values |= self._refusals(ctx)
        if (counted := self._signins()) is not None:
            values |= counted
        return [Reading(values)]

    @staticmethod
    def _certificate(domain: str, caddy: dict[str, str]) -> dict[str, float]:
        left = [
            days for crt in _certificates(domain, caddy) if (days := days_left(crt)) is not None
        ]
        return {"cert_days": max(left)} if left else {}

    def _refusals(self, ctx: Context) -> dict[str, float]:
        counted = refusals(refused_log())
        if counted is None:
            return {}
        per, burst = counted
        values: dict[str, float] = {f"refused_{why}_h": per[why] for why in REASONS}
        values["refused_h"] = sum(per[why] for why in GUARDS)
        values["burst_429"] = burst
        for metric, times in (("refused_h", "refused_x"), ("refused_probe_h", "probe_x")):
            usual = ctx.usual(metric, "")
            if usual is None:  # nothing learned for this hour (FALLBACK_USUAL)
                usual = FALLBACK_USUAL
            values[times] = values[metric] / max(usual, LEAST_USUAL)
        return values


def _site() -> dict | None:
    try:
        site = json.loads(Path("~/.config/pronis/web.json").expanduser().read_text())
    except (OSError, ValueError):
        return None
    return site if isinstance(site, dict) else None


def refused_log() -> Path:
    # web.sh's WEB_STATE: the state home, else ~/.local/state.
    state = os.environ.get("XDG_STATE_HOME") or "~/.local/state"
    return Path(state).expanduser() / "pronis/web/refused.log"


def _certificates(domain: str, caddy: dict[str, str]) -> list[Path]:
    # The unit's own XDG_DATA_HOME wins: Caddy keeps its certificates where that says.
    env = dict(re.findall(r"(\w+)=(\S*)", caddy.get("Environment", "")))
    data = env.get("XDG_DATA_HOME") or os.environ.get("XDG_DATA_HOME") or "~/.local/share"
    folder = Path(data).expanduser() / "caddy/certificates"
    return sorted(folder.glob(f"*/{domain}/{domain}.crt"))


def _items(blob: bytes, at: int, end: int) -> list[tuple[int, int, int]]:
    """The DER items between `at` and `end` as (tag, contents begin, contents end)."""
    found = []
    while at < end:
        tag, size = blob[at], blob[at + 1]
        at += 2
        if size & 0x80:
            count = size & 0x7F
            size, at = int.from_bytes(blob[at : at + count]), at + count
        if at + size > end:
            raise ValueError("cut off")
        found.append((tag, at, at + size))
        at += size
    return found


def days_left(crt: Path, now: float | None = None) -> float | None:
    """Days until a PEM certificate's notAfter, or None when the file cannot be read as one."""
    try:
        pem = crt.read_text()
        blob = ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN CERTIFICATE-----") :])
        _, begin, end = _items(blob, 0, len(blob))[0]  # Certificate
        _, begin, end = _items(blob, begin, end)[0]  # its TBSCertificate
        body = _items(blob, begin, end)
        # An optional version comes first; then serial, algorithm, issuer and the validity.
        _, begin, end = body[4 if body[0][0] == 0xA0 else 3]
        tag, begin, end = _items(blob, begin, end)[1]  # notAfter, after notBefore
        text = blob[begin:end].decode("ascii")
        fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
        ends = datetime.strptime(text, fmt).replace(tzinfo=UTC).timestamp()
    except (OSError, ValueError, IndexError, UnicodeError):
        return None
    return (ends - (datetime.now(UTC).timestamp() if now is None else now)) / 86400


def addresses(domain: str) -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)}
    except OSError:
        return set()


def public_address() -> str | None:
    """The IPv4 address the outside sees this connection as, or None."""
    try:
        with urllib.request.urlopen(TRACE, timeout=5) as answer:  # noqa: S310 - fixed https URL
            text = answer.read(4096).decode("ascii", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None
    found = re.search(r"^ip=(\d{1,3}(?:\.\d{1,3}){3})$", text, re.M)
    return found[1] if found else None


def _lines(path: Path) -> Iterable[str]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from handle


def refusals(log: Path, now: float | None = None) -> tuple[Counter[str], int] | None:
    """Refused requests of the last hour by reason, and the most 429s one address got in the last
    10 minutes. Read whole each time, so a log rolled or cut short needs no bookmark. None when
    there is no log, or one that is only unreadable lines."""
    now = datetime.now(UTC).timestamp() if now is None else now
    files = [log, *log.parent.glob(f"{log.stem}-*{log.suffix}*")]
    per, hot, seen, unreadable = Counter(), Counter(), 0, 0
    for path in files:
        try:
            # A rolled file whose last write is older than the hour holds nothing in it.
            if path != log and path.stat().st_mtime < now - HOUR_S:
                continue
            for line in _lines(path):
                seen += 1
                try:
                    row = json.loads(line)
                    at, why = float(row["ts"]), row["reason"]
                    # rate_limit keys on client_ip; the socket's peer is a proxy's if one is trusted
                    who = row["request"].get("client_ip") or row["request"]["remote_ip"]
                    status = row.get("status")
                    if not isinstance(who, str):
                        raise TypeError(who)
                except (ValueError, KeyError, TypeError, AttributeError):
                    unreadable += 1
                    continue
                if now - HOUR_S <= at <= now and why in REASONS:
                    per[why] += 1
                    if status == 429 and now - BURST_S <= at:
                        hot[who] += 1
        except (OSError, EOFError):
            if path == log:
                return None
    if not log.exists() or (seen and seen == unreadable):
        return None
    return per, max(hot.values(), default=0)


def sign_ins() -> dict[str, float] | None:
    """Sign-ins and failed ones since midnight, counted off the sign-in proxy's journal."""
    since_midnight = ["--since", "today", "-o", "cat", "--no-pager", "-q"]
    shown = output(["journalctl", "--user", "-u", UNITS[1], *since_midnight])
    if shown is None:
        return None
    found = Counter(match[1] for match in SIGN_IN.finditer(shown))
    return {"signins_day": found["AuthSuccess"], "failed_day": found["AuthFailure"]}
