"""AFK gate for the Background slot's dream tick.

Blueprint: nanoclaw's zero-token bash gate covers "did anything change since
the last tick"; the AFK check is the piece the field survey found nowhere
(`adapters/dream_gate.sh` is the other half). House rule + PRD R12 applies
here too: when AW can't answer, the gate does not guess the owner is away —
it returns `None`, which a caller must treat as "do not run the dream tick".
"""

from __future__ import annotations

from adapters.activitywatch import AWConnectionError, discover_buckets, fetch_events

DEFAULT_AFK_MINUTES = 10.0


def away_for_at_least(aw_url: str, minutes: float = DEFAULT_AFK_MINUTES) -> bool | None:
    """True once the most recent afkstatus event is `afk` and has held for
    `minutes`; False while the owner is present; None when AW has nothing to
    say (unreachable, no afk bucket yet, or the bucket is still empty).
    """
    try:
        bucket_id = discover_buckets(aw_url).get("afk")
        if bucket_id is None:
            return None
        events = fetch_events(aw_url, bucket_id)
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
