"""Runtime-context contract: small current-state files the adapters maintain
under one directory, so R4's dispatch briefing reads one ordered set of files
instead of querying every sense (PRD "desktop senses contract").

Six files, one per facet of "what's happening right now":
  active_window  - C3 ActivityWatch currentwindow bucket (app, title)
  activity       - C3 ActivityWatch afkstatus bucket (away/active, duration)
  system         - C2 D-Bus notify (the latest desktop notification)
  workspace      - C4 watchdog (recently changed files under the watched roots)
  machine        - machine adapter (CPU temp and load, RAM, battery, power, GPU awake)
  network        - C3 ActivityWatch reachability (is the AW sense itself up)

READ_PRIORITY is the order a dispatch briefing reads them in: what the owner
is doing right now outranks background telemetry. AT-SPI (the accessibility
tree) is the documented future source for window *content*; nothing here
builds it, so active_window stays title-only until it lands.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from senses.pronis_env import env_value

DEFAULT_DIR = "~/.local/state/hai-senses/context"

# Token budget per file (~4 bytes/token, a stable rule of thumb that needs no
# tokenizer dependency). List order is READ_PRIORITY.
BUDGET_TOKENS: dict[str, int] = {
    "active_window": 60,
    "activity": 40,
    "system": 120,
    "workspace": 200,
    "machine": 60,
    "network": 40,
}
READ_PRIORITY: tuple[str, ...] = (
    "active_window", "activity", "system", "workspace", "machine", "network",
)
BYTES_PER_TOKEN = 4

log = logging.getLogger("hai_senses.context_files")


def context_dir(env: dict[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    return Path(env_value(env, "PRONIS_CONTEXT_DIR", DEFAULT_DIR)).expanduser()


def budget_bytes(name: str) -> int:
    return BUDGET_TOKENS[name] * BYTES_PER_TOKEN


def write_state(name: str, state: dict[str, Any], env: dict[str, str] | None = None) -> Path:
    """Atomically overwrite `name`'s current-state file with `state` plus a
    write timestamp. A payload that doesn't fit the budget is replaced with a
    minimal `truncated` marker instead of being written over budget or
    half-written — R4 must never read a corrupt or oversized file.
    """
    if name not in BUDGET_TOKENS:
        raise ValueError(f"unknown context file {name!r}")
    body = {**state, "written_at": time.time()}
    encoded = json.dumps(body, separators=(",", ":"))
    limit = budget_bytes(name)
    if len(encoded.encode("utf-8")) > limit:
        fallback = {"truncated": True, "written_at": body["written_at"]}
        encoded = json.dumps(fallback, separators=(",", ":"))
    directory = context_dir(env)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.json"
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(encoded, encoding="utf-8")
    tmp.replace(path)
    return path


def write_state_safe(
    name: str, state: dict[str, Any], env: dict[str, str] | None = None
) -> bool:
    """`write_state`, but a failure (context dir not writable, disk full)
    is logged and swallowed — an adapter's real job is forwarding the event
    to the ingest door, and that must never break on a side file.
    """
    try:
        write_state(name, state, env)
        return True
    except OSError as exc:
        log.warning("context file %s not written: %s", name, exc)
        return False


def read_context(env: dict[str, str] | None = None) -> list[tuple[str, dict[str, Any]]]:
    """Every present file, in READ_PRIORITY order. A file that hasn't been
    written yet is skipped, never fabricated — same house rule as the senses
    themselves: no adapter having run yet is not the same as "empty".
    """
    directory = context_dir(env)
    found = []
    for name in READ_PRIORITY:
        path = directory / f"{name}.json"
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError:
            continue
        try:
            found.append((name, json.loads(raw)))
        except ValueError:
            continue
    return found
