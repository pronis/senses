"""The wire shape of a sense event, and the taint stamped on it at the door."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

# Spec 2 rule 1: every payload through this door is EXTERNAL, no adapter exempted.
# It is a constant and never read off the request, so a caller cannot ask for less.
TAINT = "EXTERNAL"


class InvalidEvent(ValueError):
    """The body is not a sense event; the door refuses it rather than guessing."""


@dataclass(frozen=True)
class SenseEvent:
    source: str
    kind: str
    payload: dict[str, Any]
    urgency: float
    sender: str | None = None
    taint: str = TAINT

    @classmethod
    def parse(cls, body: Any) -> SenseEvent:
        if not isinstance(body, dict):
            raise InvalidEvent("body must be a JSON object")
        source = _text(body, "source")
        kind = _text(body, "kind")
        payload = body.get("payload")
        if not isinstance(payload, dict):
            raise InvalidEvent("payload must be a JSON object")
        urgency = body.get("urgency")
        if isinstance(urgency, bool) or not isinstance(urgency, (int, float)):
            raise InvalidEvent("urgency must be a number in 0.0-1.0")
        if not 0.0 <= urgency <= 1.0:
            raise InvalidEvent("urgency must be in 0.0-1.0")
        sender = body.get("sender")
        if sender is not None and not isinstance(sender, str):
            raise InvalidEvent("sender must be a string or null")
        return cls(source, kind, payload, float(urgency), sender)

    @property
    def payload_hash(self) -> str:
        return payload_hash(self.payload)

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "kind": self.kind,
            "payload": self.payload,
            "urgency": self.urgency,
            "sender": self.sender,
            "taint": self.taint,
        }


def payload_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _text(body: dict[str, Any], key: str) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value.strip():
        raise InvalidEvent(f"{key} must be a non-empty string")
    return value.strip()
