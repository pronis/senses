"""The browser door: Caddy and the sign-in proxy running, the certificate, the domain's address,
and what the site turned away, as counts only.

It reads nothing about a visitor. Refused requests come from the door's own `refused.log` and
sign-ins from the sign-in proxy's journal; both are reduced to numbers here, and an address or an
email never leaves this module.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import logging
import math
import os
import re
import socket
import sqlite3
import ssl
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from senses import settings
from senses.checks import Check, Context, Every, Metric, Reading, Rule, output
from senses.checks.services import units
from senses.state import state_path

log = logging.getLogger("senses.checks.web")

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
#: to the line's start. A failure counts on its verdict line only: a callback without the right
#: CSRF cookie writes a detail line before it, and a session cut for a login no longer listed
#: ("Invalid authorization via session") is not a sign-in that failed.
SIGN_IN = re.compile(
    r"^\S+ - \S* - .* \[\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\] "
    r"\[(AuthSuccess|AuthFailure(?=\] Invalid authentication via OAuth2))\] ",
    re.M,
)
#: One attempt as oauth2-proxy's auth log writes it, `who` being the address or `-`.
ATTEMPT = re.compile(
    r"^\S+ - \S* - (?P<who>\S+) \[\d{4}/\d\d/\d\d (?P<at>\d\d:\d\d):\d\d\] "
    r"\[(?P<tag>AuthSuccess|AuthFailure)\] (?P<text>.*)$",
    re.M,
)
#: An address as shown: printable characters only, so a name cannot carry an escape sequence or
#: reorder the line (bidirectional controls) in a notification.
MAIL = re.compile(
    r"[^\s@\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]{1,64}"
    r"@[A-Za-z0-9.-]{1,255}"
)
#: A cursor as journalctl writes it to --cursor-file: `s=<id>;i=<n>;b=...`.
CURSOR = re.compile(r"s=[0-9a-f]+;i=[0-9a-f]+;")
#: What a failed sign-in says, in the words Activity shows. A reason not listed is not copied:
#: the proxy's own text can hold codes and state.
WHY = (("CSRF token mismatch", "the sign-in page was reopened or timed out"),)
REPEAT_S = 600.0
POPUPS_PER_HOUR = 10
#: After the sender refuses a line, none is sent for this long.
RETRY_S = 300.0
#: Lines that could not be sent are kept for the next pass, up to this many.
KEEP_UNSENT = 50


def attempts(journal: str) -> list[tuple[str, str, str]]:
    """(address, minute, what happened) for each sign-in attempt that names an address. A
    refusal is `Refused at 10:14: not on the Sharing list.`; nothing of the proxy's session or
    token text is carried over, and a line without an address is left to the daily count."""
    found = []
    for line in ATTEMPT.finditer(journal):
        who, at, text = line["who"], line["at"], line["text"]
        if not MAIL.fullmatch(who) or text.startswith("Invalid authorization via session"):
            continue
        if line["tag"] == "AuthSuccess":
            found.append((who, at, "Signed in"))
        elif text.endswith("Invalid authentication via OAuth2: unauthorized"):
            # oauth2-proxy logs this word when the address is not allowed or the provider's
            # own check (groups) says no; with Google and a list of addresses, the former.
            found.append((who, at, "Refused"))
        else:
            why = next((words for needle, words in WHY if needle in text), "")
            found.append((who, at, f"Sign-in failed|{why}"))
    return found


def journal_argv(
    cursor: Path | None = None, since: int | None = None, seed: bool = False
) -> list[str]:
    """The proxy's journal. journalctl takes one of --since and --cursor-file, never both; `seed`
    reads nothing and leaves the cursor at the end of the journal."""
    if cursor is not None and since is not None:
        raise ValueError("journalctl takes one of --since and --cursor-file")
    argv = ["journalctl", "--user", "-u", UNITS[1], "-o", "cat", "--no-pager", "-q"]
    if cursor is not None:
        argv.append(f"--cursor-file={cursor}")
    if since is not None:
        argv.append(f"--since=@{since}")
    return [*argv, "-n0"] if seed else argv


def _shaped(saved: object) -> bool:
    """Whether a saved state has the fields `_tell_sign_ins` reads, each of its type and finite.
    Times are not range-checked: a clock stepped back or a lowered setting makes honest state
    look odd, so `_tell_sign_ins` clamps them each pass instead."""
    def number(x: object) -> bool:
        return isinstance(x, int | float) and not isinstance(x, bool) and math.isfinite(x)

    def rows(key: str, kinds: tuple) -> bool:
        return isinstance(saved[key], list) and all(
            isinstance(r, list) and len(r) == len(kinds)
            and all(k(v) for k, v in zip(kinds, r, strict=True))
            for r in saved[key]
        )  # fmt: skip

    text = lambda x: isinstance(x, str)  # noqa: E731
    return (
        isinstance(saved, dict)
        and all(k in saved for k in ("told", "unsent", "popups", "hold"))
        and rows("told", (text, text, number))
        and rows("unsent", (text, text, lambda x: isinstance(x, bool)))
        and isinstance(saved["popups"], list)
        and all(number(t) for t in saved["popups"])
        and number(saved["hold"])
    )


def _words(what: str, at: str) -> str:
    if what == "Signed in":
        return f"Signed in at {at}."
    if what == "Refused":
        return f"Refused at {at}: not let in, most likely not on the Sharing list."
    why = what.partition("|")[2]
    return f"Sign-in failed at {at}: {why}." if why else f"Sign-in failed at {at}."


REVIEWS_STORE = "~/.local/share/pronis/context/guest-reviews.sqlite3"
REPORT_POPUPS_PER_HOUR = 6
REPORT_BODY = "A friend sent a chat as a problem report. It is kept for up to 72 hours."
REPORTS_BODY = "Friends sent {new} chats as problem reports. Each is kept for up to 72 hours."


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
            "refused_x", "The web site turned away far more requests than usual",
            "{refused_h:.0f} requests were refused in the last hour, "
            "{refused_x:.0f} times the usual. "
            "None was served; this is usually a bot scanning for files",
            warn=10, margin=3, hold_s=600, also=("refused_h", 20), alert="refused",
        ),
        Rule(
            "burst_429", "One address hit the web site's rate limit",
            "One address sent {burst_429:.0f} requests over the limit in 10 minutes "
            "and each was refused. "
            "None was served; this is usually a bot scanning for files",
            warn=100, margin=20, alert="burst",
        ),
        Rule(
            "probe_x", "Bots are looking for secret files on the web site more than usual",
            "{refused_probe_h:.0f} requests in an hour asked for files such as /.env or /.git "
            "before sign-in and got \"not found\", {probe_x:.0f} times the usual",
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
        self._now = time.time
        self._state: dict | None = None
        self._report_popups: list[float] = []

    def read(self, ctx: Context) -> Iterable[Reading]:
        if ctx.say is not None:
            self._tell_reports(ctx.say)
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
        if ctx.say is not None:
            self._tell_sign_ins(ctx.say)
        return [Reading(values)]

    def _setting(self, name: str, default: float) -> float:
        try:
            value = float(settings.of(settings.load(settings.path()), "web").get(name, default))
        except (settings.SettingsError, TypeError, ValueError, OverflowError):
            return default
        if not math.isfinite(value):
            return default
        if value < 0:  # a negative wait is no wait; a negative window or cap means nothing
            return 0.0 if name == "signin_retry_s" else default
        return value

    def _kept(self) -> dict:
        """What outlives a restart: the repeats told, the lines not yet sent, the popups of the
        last hour and when the sender may be tried again."""
        if self._state is None:
            self._state = {"told": [], "unsent": [], "popups": [], "hold": 0.0}
            file = state_path("web-signins.json")
            try:
                saved = json.loads(file.read_text())
                if not _shaped(saved):
                    raise ValueError("wrong shape")
                self._state |= saved
            except FileNotFoundError:
                pass
            except (OSError, ValueError, RecursionError):
                log.warning("web sign-ins: the saved state is unreadable and was set aside")
                try:
                    file.replace(file.with_name(file.name + ".bad"))
                except OSError as error:
                    log.warning("web sign-ins: it could not be set aside, starts empty: %s", error)
        return self._state

    def _keep(self) -> None:
        file = state_path("web-signins.json")
        temp = file.with_name(file.name + ".tmp")
        try:
            file.parent.mkdir(parents=True, exist_ok=True)
            temp.write_text(json.dumps(self._state))
            temp.replace(file)
        except OSError as error:
            log.warning("web sign-ins: the state could not be saved: %s", error)
            with contextlib.suppress(OSError):
                temp.unlink(missing_ok=True)

    def _tell_reports(self, say: Callable[..., bool]) -> None:
        """A line in Activity for each chat a friend sent as a problem report, from any guest app
        or the site; the store keeps a report without its login, so the line names no one.

        The cursor is the newest row told: its row id and hour. Reports expire oldest first, so
        when that row is gone (or its id now carries another hour, ids restarting after the store
        emptied) every row there is new; otherwise the new ones are those past its id. Popups
        are capped per hour, the rest quiet rows: the door takes hundreds an hour from a friend."""
        # The same place context keeps it (its DEFAULT_GUEST_REVIEWS and PRONIS_GUEST_REVIEWS).
        store = Path(os.environ.get("PRONIS_GUEST_REVIEWS") or REVIEWS_STORE).expanduser()
        cursor = state_path("friend-reports.cursor")
        try:
            kept = cursor.read_text().split() if cursor.exists() else None
            seen = (int(kept[0]), kept[1]) if kept is not None else None
        except (OSError, ValueError, IndexError):
            log.warning("friend reports: the cursor is unusable; every stored report is told")
            seen = (0, "")
        try:
            if not store.exists():
                rows: list = []
                seen = (0, "")  # a store made later: its first reports are new
            else:
                with contextlib.closing(
                    sqlite3.connect(store.as_uri() + "?mode=ro", uri=True, timeout=2)
                ) as db:
                    rows = db.execute("SELECT rowid, hour FROM reviews ORDER BY rowid").fetchall()
        except (OSError, ValueError, sqlite3.Error) as error:  # ValueError: a relative path
            log.warning("friend reports: the store could not be read: %s", error)
            return
        if seen is None:
            # The first look: what is already there was sent before this check ran.
            new = []
        elif (seen[0], seen[1]) in {(rowid, hour) for rowid, hour in rows} or not seen[0]:
            new = [row for row in rows if row[0] > seen[0]]
        else:
            new = rows
        if new:
            now = self._now()
            self._report_popups = [t for t in self._report_popups if now - t < 3600]
            quiet = len(self._report_popups) >= self._setting(
                "report_popups_per_hour", REPORT_POPUPS_PER_HOUR
            )
            body = REPORT_BODY if len(new) == 1 else REPORTS_BODY.format(new=len(new))
            if not say("Feedback from a friend", body, quiet=quiet):
                log.warning("friend reports: Activity refused the line; told again next pass")
                return
            if not quiet:
                self._report_popups.append(now)
        last = rows[-1] if rows else (0, "")
        try:
            cursor.parent.mkdir(parents=True, exist_ok=True)
            temp = cursor.with_suffix(".tmp")
            temp.write_text(f"{last[0]} {last[1] or '-'}")
            temp.replace(cursor)
        except OSError as error:
            log.warning("friend reports: the cursor could not be saved: %s", error)

    def _tell_sign_ins(self, say: Callable[..., bool]) -> None:
        """One Activity line per sign-in attempt that names an address, read off the proxy's
        journal past a cursor that outlives a restart. A refusal or a failure is a popup, a
        sign-in is a quiet row; the same address and outcome inside the repeat window is told
        once, so a session renewing does not repeat itself. Popups are capped per hour across
        all addresses, the rest being quiet rows, so a scan cannot bury the desktop."""
        now = self._now()
        cursor = state_path("web-signins.cursor")
        try:
            cursor.parent.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            log.warning("web sign-ins: the state folder is unusable, pass skipped: %s", error)
            return
        try:
            if cursor.exists() and not CURSOR.match(cursor.read_text(errors="replace")):
                log.warning("web sign-ins: the cursor file is not a cursor; reading starts afresh")
                cursor.unlink()
        except OSError as error:
            log.warning("web sign-ins: the cursor file is unusable, pass skipped: %s", error)
            return
        if not cursor.exists():
            # Today's journal holds attempts told long ago: mark its end, tell nothing.
            if output(journal_argv(cursor=cursor, seed=True)) is None:
                log.warning("web sign-ins: the journal could not be marked; trying again")
            return
        retry = self._setting("signin_retry_s", RETRY_S)
        state = self._kept()
        # A clock stepped back, or a lowered retry setting, must not strand held lines.
        state["hold"] = min(state["hold"], now + retry)
        state["told"] = [[w, o, min(t, now)] for w, o, t in state["told"]]
        state["popups"] = [min(t, now) for t in state["popups"]]
        window = self._setting("signin_repeat_s", REPEAT_S)
        cap = self._setting("signin_popups_per_hour", POPUPS_PER_HOUR)
        journal = output(journal_argv(cursor=cursor))
        state["told"] = [t for t in state["told"] if now - t[2] < window]
        state["popups"] = [t for t in state["popups"] if now - t < 3600]
        for who, at, what in attempts(journal or ""):
            if any(t[:2] == [who, what] for t in state["told"]):
                continue
            state["told"].append([who, what, now])
            quiet = what == "Signed in" or len(state["popups"]) >= cap
            if not quiet:
                state["popups"].append(now)
            state["unsent"].append([f"Web sign-in: {who}", _words(what, at), quiet])
        del state["unsent"][:-KEEP_UNSENT]
        # shortcut: held lines wait in this file only; a box wiped between passes loses them
        if now >= state["hold"]:
            while state["unsent"]:
                title, body, quiet = state["unsent"][0]
                if not say(title, body, quiet=quiet):
                    state["hold"] = now + retry
                    break
                del state["unsent"][0]
        self._keep()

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
        # Caddy's .crt carries the issuer chain after the site's own certificate: read the first.
        first = pem[pem.index("-----BEGIN CERTIFICATE-----") :]
        end = "-----END CERTIFICATE-----"
        blob = ssl.PEM_cert_to_DER_cert(first[: first.index(end) + len(end)])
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
