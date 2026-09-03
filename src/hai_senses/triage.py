"""The triage score table (PRD R9): one band per event, one sentence saying why.

The table is config, not code: four bands with a minimum score each, plus
per-source overrides for senses whose traffic is ambient rather than
addressed at the owner. A source that must never reach a band is given a
threshold above 1.0 for it, which no score can meet.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

DROP = "drop"
ACKNOWLEDGE = "acknowledge"
REACT = "react"
ESCALATE = "escalate"

# Bands in ascending order of the score that enters them.
DEFAULT_THRESHOLDS: dict[str, float] = {
    DROP: 0.10,
    ACKNOWLEDGE: 0.35,
    REACT: 0.65,
    ESCALATE: 0.90,
}

# Ambient telemetry describes what the owner is doing; it is never addressed to
# him, so it needs a higher bar to act on and may not escalate at all.
DEFAULT_PER_SOURCE: dict[str, dict[str, float]] = {
    "activitywatch": {ACKNOWLEDGE: 0.55, REACT: 0.85, ESCALATE: 1.01},
    "watchdog": {ACKNOWLEDGE: 0.50, REACT: 0.80, ESCALATE: 1.01},
}


class SenseEventType(StrEnum):
    """Event types this sidecar publishes on the OpenJarvis bus.

    Its own namespace: ``EventType`` is upstream's and this lane makes zero
    upstream edits, and ``EventBus`` keys subscribers by whatever hashable it
    is handed.
    """

    SENSE_TRIAGE_DECIDED = "sense_triage_decided"


@dataclass(frozen=True)
class TriageDecision:
    action: str
    score: float
    reason: str
    threshold: float


@dataclass(frozen=True)
class TriageTable:
    """Score bands, globally and per source."""

    thresholds: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_THRESHOLDS))
    per_source: dict[str, dict[str, float]] = field(
        default_factory=lambda: {s: dict(t) for s, t in DEFAULT_PER_SOURCE.items()}
    )

    def for_source(self, source: str) -> dict[str, float]:
        merged = dict(self.thresholds)
        merged.update(self.per_source.get(source, {}))
        return merged

    def decide(self, source: str, kind: str, score: float) -> TriageDecision:
        """Pick the highest band the score reaches; below every band is a drop."""
        bands = self.for_source(source)
        action, threshold = DROP, bands[DROP]
        for candidate in (ACKNOWLEDGE, REACT, ESCALATE):
            if score >= bands[candidate]:
                action, threshold = candidate, bands[candidate]
        reason = _reason(source, kind, score, action, bands)
        return TriageDecision(action=action, score=score, reason=reason, threshold=threshold)


def _reason(source: str, kind: str, score: float, action: str, bands: dict[str, float]) -> str:
    """One sentence, written from the numbers that produced the decision."""
    if action == DROP:
        return (
            f"{source}/{kind} scored {score:.2f}, under the {bands[ACKNOWLEDGE]:.2f} "
            f"acknowledge threshold for {source}, so it is dropped."
        )
    higher = {ACKNOWLEDGE: REACT, REACT: ESCALATE}.get(action)
    if higher is None:
        return (
            f"{source}/{kind} scored {score:.2f}, at or above the {bands[ESCALATE]:.2f} escalate "
            f"threshold for {source}, so it escalates."
        )
    return (
        f"{source}/{kind} scored {score:.2f}, at or above {bands[action]:.2f} but under the "
        f"{bands[higher]:.2f} needed to {higher}, so it is marked {action}."
    )
