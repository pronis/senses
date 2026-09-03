"""Per-source change-detection gate: the daemon's own zero-token filter, sat
between the channel drain and triage (nanoclaw's principle, applied to a
live stream rather than one scheduler tick — Blueprint §Background).

Two questions answered in plain code, no model involved:
  - has this source's *content* actually moved, once its volatile fields (a
    duration counter ticking, a re-stamped timestamp) are set aside — or is
    this the same reading arriving again? A repeat within the source's own
    interval threshold never reaches triage.
  - is this source suddenly far noisier than usual? A rate spike is never
    smoothed away — it still reaches triage, carrying a marker instead.

Defaults are conservative: a source with no policy configured is never
throttled by this gate. House rule R12 is "never guess", and silently
deciding an unconfigured source's repeats don't matter would be a guess;
only the sources triage.py already treats as ambient telemetry get one.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

DEFAULT_SPIKE_WINDOW_S = 60.0


@dataclass(frozen=True)
class SourcePolicy:
    """Per-source change-detection knobs.

    ``ignore_keys`` are payload fields that tick on every poll without the
    reading actually changing; they never enter the content hash.
    ``min_interval_s`` is the dedup threshold beyond the queue's own 60s
    window: identical content from the same source+kind is a no-change tick
    until this many seconds have passed. ``spike_threshold`` events of this
    source within ``spike_window_s`` is a rate threshold; 0 disables spike
    detection for the source.
    """

    ignore_keys: frozenset[str] = frozenset()
    min_interval_s: float = 0.0
    spike_window_s: float = DEFAULT_SPIKE_WINDOW_S
    spike_threshold: int = 0


# Ambient telemetry, the same sources triage.py already raises the bar for:
# a window/afk tick or a file mtime is dedupped across minutes, not the
# queue's 60s, and a burst of either is worth a marker rather than a queue
# full of drops.
DEFAULT_POLICIES: dict[str, SourcePolicy] = {
    "activitywatch": SourcePolicy(
        ignore_keys=frozenset({"timestamp", "duration"}),
        min_interval_s=300.0,
        spike_threshold=30,
    ),
    "watchdog": SourcePolicy(
        ignore_keys=frozenset({"mtime"}),
        min_interval_s=120.0,
        spike_threshold=30,
    ),
}

# Nothing configured for a source: never throttle it — see module docstring.
DEFAULT_POLICY = SourcePolicy()


@dataclass(frozen=True)
class GateDecision:
    forward: bool
    spike: bool
    reason: str


class ChangeGate:
    """Stateful per-process gate: remembers the last forwarded content per
    (source, kind, content) and the recent arrival times per source.
    """

    def __init__(self, policies: dict[str, SourcePolicy] | None = None) -> None:
        self._policies = dict(DEFAULT_POLICIES) if policies is None else dict(policies)
        self._last: dict[tuple[str, str, str], float] = {}
        self._recent: dict[str, deque[float]] = {}

    def policy_for(self, source: str) -> SourcePolicy:
        return self._policies.get(source, DEFAULT_POLICY)

    def evaluate(
        self, source: str, kind: str, payload: dict[str, Any], now: float | None = None
    ) -> GateDecision:
        now = time.time() if now is None else now
        policy = self.policy_for(source)
        spike = self._is_spike(source, now, policy)
        key = (source, kind, _content_hash(payload, policy.ignore_keys))
        last = self._last.get(key)
        if last is not None and now - last < policy.min_interval_s and not spike:
            return GateDecision(
                forward=False,
                spike=False,
                reason=(
                    f"{source}/{kind} unchanged for under {policy.min_interval_s:.0f}s, "
                    "no-change tick suppressed"
                ),
            )
        self._last[key] = now
        if spike:
            return GateDecision(
                forward=True,
                spike=True,
                reason=(
                    f"{source} rate spike: at least {policy.spike_threshold} events within "
                    f"{policy.spike_window_s:.0f}s"
                ),
            )
        return GateDecision(forward=True, spike=False, reason=f"{source}/{kind} content changed")

    def _is_spike(self, source: str, now: float, policy: SourcePolicy) -> bool:
        if policy.spike_threshold <= 0:
            return False
        recent = self._recent.setdefault(source, deque())
        recent.append(now)
        cutoff = now - policy.spike_window_s
        while recent and recent[0] < cutoff:
            recent.popleft()
        return len(recent) >= policy.spike_threshold


def _content_hash(payload: dict[str, Any], ignore_keys: frozenset[str]) -> str:
    filtered = {k: v for k, v in payload.items() if k not in ignore_keys}
    canonical = json.dumps(filtered, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = ["DEFAULT_POLICIES", "ChangeGate", "GateDecision", "SourcePolicy"]
