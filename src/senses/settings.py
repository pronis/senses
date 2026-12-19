"""`~/.config/pronis/senses.json`: which checks run on this computer, the limits it changed, and
the checks of its own it adds under `own` (`checks/own.py`). Read at each use, so a change needs
no restart. A file that cannot be read is an error to show, never "nothing is set"."""

from __future__ import annotations

import json
import math
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_PATH = "~/.config/pronis/senses.json"


class SettingsError(RuntimeError):
    """The file is there and cannot be used as it is."""


class InvalidChange(ValueError):
    """What was asked for cannot be set."""


def path(env: Mapping[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("PRONIS_SENSES_SETTINGS") or DEFAULT_PATH).expanduser()


def load(file: Path) -> dict[str, Any]:
    try:
        raw = file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        raise SettingsError(f"{file.name} cannot be read: {exc}") from exc
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise SettingsError(f"{file.name} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("checks", {}), dict):
        raise SettingsError(f"{file.name} is not a JSON object with a `checks` object")
    if not isinstance(data.get("own", []), list):
        raise SettingsError(f"`own` in {file.name} is not a list of checks")
    return data


def save(file: Path, data: dict[str, Any]) -> None:
    # A linked file keeps its link: the real one is replaced.
    file = Path(os.path.realpath(file))
    file.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=file.parent, prefix=f".{file.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        os.replace(tmp, file)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def of(data: Mapping[str, Any], check: str) -> dict[str, Any]:
    entry = data.get("checks", {}).get(check)
    return entry if isinstance(entry, dict) else {}


def tell(entry: Mapping[str, Any]) -> bool:
    """Whether the cockpit may send the terminal tab at fault a message by itself. Off unless
    this computer's file says `true`."""
    return entry.get("tell") is True


def switched(data: Mapping[str, Any], check: str, default: bool) -> bool:
    """Whether a check is on: what the file says when it says true or false, else its default."""
    on = of(data, check).get("on")
    return on if isinstance(on, bool) else default


def picked(data: Mapping[str, Any], check: str, subject: str, default: bool) -> bool:
    """Whether one thing a check lists is on, the same way."""
    subjects = of(data, check).get("subjects")
    on = subjects.get(subject) if isinstance(subjects, dict) else None
    return on if isinstance(on, bool) else default


def line(
    entry: Mapping[str, Any],
    metric: str,
    level: str,
    default: float | None,
    person_sets: bool = False,
) -> float | None:
    """A limit as this computer set it, else the check's own. Only a line the check has, or a
    warning the person sets, can be moved, and a value that is not a number leaves it where it
    was."""
    limits = entry.get("limits")
    mine = limits.get(metric) if isinstance(limits, dict) else None
    value = mine.get(level) if isinstance(mine, dict) else None
    movable = default is not None or (person_sets and level == "warn")
    if default is None and _number(value) and value <= 0:
        return None  # a person's limit of zero, saved before it was refused, alerts all day
    return value if movable and _number(value) else default


def usual(entry: Mapping[str, Any], metric: str) -> float | None:
    """What the person set as usual for a metric, which learning then never moves; None while
    it is learned."""
    set_ = entry.get("usual")
    value = set_.get(metric) if isinstance(set_, dict) else None
    return value if _number(value) and value > 0 else None


def as_left(docs: list[dict[str, Any]]) -> dict[str, Any]:
    """The settings the runner went by, read back from what it wrote of each check."""
    return {
        "own": [json.loads(doc["own"]) for doc in docs if doc.get("own", "").startswith("{")],
        "checks": {
            doc["id"]: {
                "on": doc["on"], "tell": doc["tell"],
                "limits": {
                    rule["metric"]: {level: rule[level] for level in ("warn", "critical")}
                    for rule in doc["rules"]
                },
            }
            for doc in docs
        }
    }  # fmt: skip


def change(file: Path, checks: list[dict[str, Any]], asked: Any) -> None:
    """One change from the panel: a check switched on or off, its limits moved, `tell`
    switched for a check that a terminal tab can be the cause of, or one thing it lists
    (`subject`) switched on or off.

    `checks` is the runner's own list, so only a check that exists, and only a line it has,
    can be named: the panel can never add a check or a command through here."""
    if not isinstance(asked, dict) or set(asked) - {
        "check", "subject", "on", "limits", "tell", "usual"
    }:  # fmt: skip
        raise InvalidChange("send a `check` with `on`, `limits`, `usual` or `tell`")
    doc = next((doc for doc in checks if doc["id"] == asked.get("check")), None)
    if doc is None:
        raise InvalidChange("no such check")
    data = load(file)
    entry = dict(of(data, doc["id"]))
    if "subject" in asked:
        _pick(doc, entry, asked)
    elif "on" in asked:
        if not isinstance(asked["on"], bool):
            raise InvalidChange("`on` is true or false")
        entry["on"] = asked["on"]
    if "tell" in asked:
        if not isinstance(asked["tell"], bool) or not doc.get("blames"):
            raise InvalidChange("`tell` is true or false, for a check a terminal can cause")
        entry["tell"] = asked["tell"]
    if "limits" in asked:
        entry["limits"] = _limits(doc, entry.get("limits"), asked["limits"])
        if not entry["limits"]:
            del entry["limits"]
    if "usual" in asked:
        entry["usual"] = _usual(doc, entry.get("usual"), asked["usual"])
        if not entry["usual"]:
            del entry["usual"]
    data["checks"] = {**data.get("checks", {}), doc["id"]: entry}
    save(file, data)


def _pick(doc: Mapping[str, Any], entry: dict[str, Any], asked: Mapping[str, Any]) -> None:
    listed = [r["subject"] for r in doc["readings"] if doc.get("picks") and "on" in r["values"]]
    if asked["subject"] not in listed:
        raise InvalidChange("this check lists no such thing")
    if set(asked) != {"check", "subject", "on"} or not isinstance(asked["on"], bool):
        raise InvalidChange("a `subject` is switched with `on`, true or false")
    before = entry.get("subjects")
    kept = before if isinstance(before, dict) else {}
    entry["subjects"] = {**kept, asked["subject"]: asked["on"]}


def _limits(doc: Mapping[str, Any], before: Any, asked: Any) -> dict[str, Any]:
    rules, metrics = doc["rules"], doc["metrics"]
    if not isinstance(asked, dict):
        raise InvalidChange("`limits` is an object of metric to its lines")
    out = dict(before) if isinstance(before, dict) else {}
    for metric, lines in asked.items():
        rule = next((rule for rule in rules if rule["metric"] == metric), None)
        if rule is None or metrics[metric]["unit"] == "yes/no":
            raise InvalidChange(f"this check has no line for {metric!r}")
        if lines is None:  # back to the check's own
            out.pop(metric, None)
            continue
        has = {level for level in ("warn", "critical") if rule["default"][level] is not None}
        if rule.get("person_sets"):
            has.add("warn")
        if not isinstance(lines, dict) or not lines or set(lines) - has:
            raise InvalidChange(f"{metric} takes {' and '.join(sorted(has))}")
        if not all(_number(value) and value >= 0 for value in lines.values()):
            raise InvalidChange("a limit is a number, zero or more")
        # A line the person sets is off until set: zero would alert all day, not switch it off.
        if rule.get("person_sets") and not all(value > 0 for value in lines.values()):
            raise InvalidChange("a limit is more than zero; empty the field to switch it off")
        mine = {**(out.get(metric) if isinstance(out.get(metric), dict) else {}), **lines}
        both = [mine.get(level, rule["default"][level]) for level in ("warn", "critical")]
        if None not in both and (both[0] < both[1] if rule["below"] else both[0] > both[1]):
            raise InvalidChange("the warning has to come before the critical line")
        out[metric] = mine
    return out


def _usual(doc: Mapping[str, Any], before: Any, asked: Any) -> dict[str, Any]:
    learned = {rule.get("usual_of") for rule in doc["rules"]} - {None, ""}
    if not isinstance(asked, dict):
        raise InvalidChange("`usual` is an object of metric to what is usual for it")
    out = dict(before) if isinstance(before, dict) else {}
    for metric, value in asked.items():
        if metric not in learned and not (value is None and metric in out):
            raise InvalidChange(f"this check learns no usual for {metric!r}")
        if value is None:  # learned again
            out.pop(metric, None)
        elif _number(value) and value > 0:
            out[metric] = value
        else:
            raise InvalidChange("what is usual is a number more than zero; empty it to learn it")
    return out


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
