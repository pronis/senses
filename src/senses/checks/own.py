"""The checks only this computer has, as its owner wrote them in `senses.json` under `own`.

    {"own": [{"id": "node", "title": "My node", "kind": "container", "container": "node"}]}

`unit` watches a systemd service, `container` a Docker container, `http` a web address, and
`command` runs a program that prints its figures as one JSON object. A command is a list of
arguments and never goes through a shell. The panel switches these checks and moves their
limits; only an edit of the file adds one, because whoever can add one can run a program.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import statistics
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from senses.checks import Check, Context, Metric, Reading, Rule, output

ID = re.compile(r"[a-z][a-z0-9-]{0,39}")
#: Never read as an option by the program it is handed to.
NAME = re.compile(r"[\w][\w@.:\\-]*")
LONGEST_S = 60.0
#: A drop below the usual needs this many days of history to have a usual, and has to look back
#: further than that or it would know one only now and then.
LEAST_DAYS = 3


class Broken(Check):
    """An entry that cannot be used: shown with the reason, and it watches nothing."""

    about = "Written in senses.json on this computer."

    def __init__(self, id_: str, title: str, why: str) -> None:
        self.id, self.title, self._why = id_, title, why

    def read(self, ctx: Context) -> Iterable[Reading]:
        raise ValueError(self._why)


class Own(Check):
    def __init__(self, entry: Mapping[str, Any]) -> None:
        kind = KINDS.get(entry.get("kind", ""))
        if kind is None:
            raise ValueError(f"`kind` is one of {', '.join(KINDS)}")
        self.id, self.title = entry["id"], _words(entry, "title")
        self.about = _words(entry, "about", "Added on this computer.")
        self.interval_s = _number(entry, "interval_s", 60.0, least=5)
        wait = min(LONGEST_S, _number(entry, "timeout_s", 20.0, least=1))
        self.timeout_s = wait + 10
        self._ask = kind(self, entry, wait)

    def read(self, ctx: Context) -> Iterable[Reading]:
        return [Reading(self._ask(ctx))]


def load(
    data: Mapping[str, Any], taken: Iterable[str]
) -> dict[str, tuple[str, Callable[[], Check]]]:
    """Every entry under `own`: its id, what it says as one JSON text, and how to make it. One
    with no id to go by gets a name no id can be, and the reason in place of the text."""
    found: dict[str, tuple[str, Callable[[], Check]]] = {}
    taken = set(taken)
    for number, entry in enumerate(data.get("own", []), 1):
        name = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not ID.fullmatch(name) or name in taken or name in found:
            why = f"entry {number} under `own` needs an `id` of its own: small letters, digits, -"
            spare = f"own.{number}"
            found[spare] = (why, lambda spare=spare, why=why: Broken(spare, spare, why))
            continue
        found[name] = (json.dumps(entry, sort_keys=True), lambda entry=entry: make(entry))
    return found


def make(entry: Mapping[str, Any]) -> Check:
    try:
        return Own(entry)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        title = entry.get("title")
        why = f"`{exc.args[0]}` is missing" if isinstance(exc, KeyError) else str(exc)
        return Broken(entry["id"], title if isinstance(title, str) else entry["id"], why)


# -- the kinds: each sets the check's figures and lines, and returns how to read them ------------

Ask = Callable[[Context], dict[str, float]]


def _running(check: Own, entry: Mapping[str, Any], what: str, label: str = "Running") -> None:
    check.metrics = {"up": Metric(label, "yes/no")}
    warns = entry.get("level", "critical")
    if warns not in ("warn", "critical"):
        raise ValueError("`level` is warn or critical")
    check.rules = (
        Rule(
            "up", f"{check.title} is down", what, below=True,
            hold_s=_number(entry, "hold_s", 120.0), **{warns: 0},
        ),
    )  # fmt: skip


def _unit(check: Own, entry: Mapping[str, Any], wait: float) -> Ask:
    name = _name(entry, "unit")
    whose = [] if entry.get("system") is True else ["--user"]
    _running(check, entry, f"The service {name} is not running, or keeps restarting")
    started: list[int] = []

    def ask(ctx: Context) -> dict[str, float]:
        asked = "LoadState,ActiveState,SubState,NRestarts"
        argv = ["systemctl", *whose, "show", name, "-p", asked]
        said = output(argv, wait)
        if said is None:
            raise RuntimeError("systemctl does not answer")
        state = dict(line.split("=", 1) for line in said.splitlines() if "=" in line)
        if state.get("LoadState") == "not-found":
            raise RuntimeError(f"this computer has no service {name}")
        up = state.get("ActiveState") in ("active", "activating", "reloading", "refreshing")
        # One that crashes every few seconds is mostly seen while it is up.
        restarts = int(state.get("NRestarts") or 0)
        again = bool(started) and restarts > started[-1]
        started[:] = [restarts]
        return {"up": up and not again and state.get("SubState") != "auto-restart"}

    return ask


def _container(check: Own, entry: Mapping[str, Any], wait: float) -> Ask:
    name = _name(entry, "container")
    _running(check, entry, f"The container {name} is not running or not healthy")

    def ask(ctx: Context) -> dict[str, float]:
        # Listed, not inspected: that ends in an error both for a container that is gone and
        # for a Docker that does not answer, and only the first is the container's fault.
        said = output(
            ["docker", "ps", "--all", "--filter", f"name=^/{re.escape(name)}$",
             "--format", "{{.State}} {{.Status}}"], wait,
        )  # fmt: skip
        if said is None:
            raise RuntimeError("Docker does not answer")
        return {"up": said.startswith("running") and "(unhealthy)" not in said}

    return ask


def _http(check: Own, entry: Mapping[str, Any], wait: float) -> Ask:
    url = entry["url"]
    if not isinstance(url, str) or not re.match(r"https?://[^/]", url):
        raise ValueError("`url` starts with http:// or https://")
    _running(check, entry, "It gives no answer, or an error", "Answering")
    check.metrics = {"ms": Metric("Answers in", "ms"), **check.metrics}

    def ask(ctx: Context) -> dict[str, float]:
        began = time.monotonic()
        try:
            request = urllib.request.Request(url, headers={"user-agent": "desktop-senses"})
            with urllib.request.urlopen(request, timeout=wait):  # noqa: S310 - checked above
                return {"up": True, "ms": 1000 * (time.monotonic() - began)}
        except http.client.InvalidURL as exc:
            raise RuntimeError(f"`url` cannot be used: {exc}") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            return {"up": False}

    return ask


def _command(check: Own, entry: Mapping[str, Any], wait: float) -> Ask:
    argv = entry["command"]
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("`command` is a list: the program, then each argument")
    argv = [os.path.expanduser(part) for part in argv]
    described = entry["metrics"]
    if not isinstance(described, dict) or not described:
        raise ValueError("`metrics` names each figure the command prints")
    check.metrics = {
        name: Metric(_words(m, "label"), _words(m, "unit", ""), m.get("keep", True) is True)
        for name, m in described.items()
    }
    drops = {
        name: (m["drop_of"], _number(m, "days", 7.0, least=LEAST_DAYS + 1))
        for name, m in described.items() if "drop_of" in m
    }  # fmt: skip
    if not {of for of, _ in drops.values()} <= set(described) - set(drops):
        raise ValueError("`drop_of` is another figure the command prints")
    check.rules = tuple(_rule(rule, check.metrics) for rule in entry.get("rules", []))
    about = [rule.metric for rule in check.rules]
    if twice := next((metric for metric in about if about.count(metric) > 1), None):
        raise ValueError(f"two rules are about {twice!r}: put `warn` and `critical` in one")
    check.learns = True

    def ask(ctx: Context) -> dict[str, float]:
        said = _printed(argv, wait)
        values = {
            name: value for name in check.metrics
            if name not in drops and _is_number(value := said.get(name))
        }  # fmt: skip
        if not values:
            raise RuntimeError("the command printed none of its figures")
        for name, (of, days) in drops.items():
            before = ctx.past(of, "", days * 24)
            known = before and before[-1][0] - before[0][0] >= LEAST_DAYS * 86400
            if known and of in values:
                usual = statistics.median(value for _, value in before)
                values[name] = max(0.0, usual - values[of])
        return values

    return ask


KINDS: dict[str, Callable[[Own, Mapping[str, Any], float], Ask]] = {
    "unit": _unit, "container": _container, "http": _http, "command": _command,
}  # fmt: skip


def _printed(argv: list[str], wait: float) -> dict[str, Any]:
    try:
        done = subprocess.run(  # noqa: S603 - an argument list, never a shell
            argv, capture_output=True, text=True, errors="replace", timeout=wait,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"the command gave no answer in {wait:.0f} s") from None
    except OSError as exc:
        raise RuntimeError(f"the command cannot be run: {exc.strerror}") from None
    if done.returncode:
        last = (done.stderr.strip().splitlines() or ["it said nothing"])[-1]
        raise RuntimeError(f"the command failed ({done.returncode}): {last[:200]}")
    try:
        said = json.loads(done.stdout)
    except ValueError:
        said = None
    if not isinstance(said, dict):
        raise RuntimeError("the command did not print one JSON object")
    return said


def _rule(asked: Mapping[str, Any], metrics: Mapping[str, Metric]) -> Rule:
    metric = asked["metric"]
    if metric not in metrics:
        raise ValueError(f"a rule is about {metric!r}, which is not under `metrics`")
    lines = {level: asked[level] for level in ("warn", "critical") if level in asked}
    if not lines or not all(_is_number(line) for line in lines.values()):
        raise ValueError(f"the rule about {metric!r} needs a `warn` or `critical` number")
    text = _words(asked, "text")
    try:
        text.format(subject="", **dict.fromkeys(metrics, 1.0))
    except (KeyError, IndexError, ValueError, AttributeError) as exc:
        why = f"the text of the rule about {metric!r} cannot be filled in: {exc}"
        raise ValueError(why) from exc
    return Rule(
        metric, _words(asked, "title"), text, below=asked.get("below") is True,
        margin=_number(asked, "margin", 0.0), hold_s=_number(asked, "hold_s", 0.0),
        alert=_words(asked, "alert", ""), remind_s=_number(asked, "remind_s", 6 * 3600.0, least=60),
        **lines,
    )  # fmt: skip


def _words(entry: Mapping[str, Any], key: str, default: str | None = None) -> str:
    value = entry.get(key, default)
    if not isinstance(value, str) or (default is None and not value):
        raise ValueError(f"`{key}` is missing or not a text")
    return value


def _name(entry: Mapping[str, Any], key: str) -> str:
    value = _words(entry, key)
    if not NAME.fullmatch(value):
        raise ValueError(f"`{key}` is not a name this computer can have")
    return value


def _number(entry: Mapping[str, Any], key: str, default: float, least: float = 0) -> float:
    value = entry.get(key, default)
    if not _is_number(value) or isinstance(value, bool) or value < least:
        raise ValueError(f"`{key}` is a number, {least:g} or more")
    return float(value)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and math.isfinite(value)
