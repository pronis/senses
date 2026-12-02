"""AFK gate for the Background slot's dream tick.

Blueprint: nanoclaw's zero-token bash gate covers "did anything change since
the last tick"; the AFK check is the piece the field survey found nowhere
(`adapters/dream_gate.sh` is the other half). House rule + PRD R12 applies
here too: when AW can't answer, the gate does not guess the owner is away —
it returns `None`, which a caller must treat as "do not run the dream tick".
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

DEFAULT_AFK_MINUTES = 10.0
REQUEST_TIMEOUT_S = 5.0


class AWConnectionError(RuntimeError):
    """The AW REST API could not be reached or answered incoherently."""


def _get_json(url: str):
    # Read here on purpose: the core gate must not import the Desktop senses addon's adapter,
    # which is a separate, optional (and proprietary) repo that may not be on the box.
    request = urllib.request.Request(url, headers={"accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_S) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise AWConnectionError(f"{url}: {exc}") from exc


def _afk_bucket(aw_url: str) -> str | None:
    """This box's afkstatus bucket; buckets aw-sync imported carry another box's hostname."""
    buckets = _get_json(f"{aw_url.rstrip('/')}/api/0/buckets/")
    if not isinstance(buckets, dict):
        raise AWConnectionError(f"{aw_url}: bucket listing was not an object")
    here = socket.gethostname()
    return next(
        (
            bucket_id
            for bucket_id, info in buckets.items()
            if (info or {}).get("hostname") == here and (info or {}).get("type") == "afkstatus"
        ),
        None,
    )


def away_for_at_least(aw_url: str, minutes: float = DEFAULT_AFK_MINUTES) -> bool | None:
    """True once the most recent afkstatus event is `afk` and has held for
    `minutes`; False while the owner is present; None when AW has nothing to
    say (unreachable, no afk bucket yet, or the bucket is still empty).
    """
    try:
        bucket_id = _afk_bucket(aw_url)
        if bucket_id is None:
            return None
        events = _get_json(f"{aw_url.rstrip('/')}/api/0/buckets/{bucket_id}/events")
        if not isinstance(events, list):
            return None
    except AWConnectionError:
        return None
    if not events:
        return None
    latest = max(events, key=lambda e: e["timestamp"])
    if (latest.get("data") or {}).get("status") != "afk":
        return False
    return latest.get("duration", 0.0) >= minutes * 60


def main() -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="AFK gate for the Background slot's dream tick")
    parser.add_argument("--aw-url", default="http://127.0.0.1:5600")
    parser.add_argument("--minutes", type=float, default=DEFAULT_AFK_MINUTES)
    args = parser.parse_args()
    print(json.dumps({"away": away_for_at_least(args.aw_url, args.minutes)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
