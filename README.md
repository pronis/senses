# hai-senses

HAI OS senses: the ingest daemon (`:18702`, EXTERNAL taint stamped at the door), adapters (D-Bus notifications, ActivityWatch, file watch), the real Matrix channel, and the bridge draining it all onto the OpenJarvis channel bus with the triage score table. Contract: Spec 2 in the vault's `HAI OS Fabric Specs.md`.

Part of HAI OS — OpenJarvis (fork: EvolveJarvis) is the core; this is a sidecar. Build-week rules: `hai-os/RULES.md`.

## The ingest door (`:18702`)

One authenticated endpoint. Every payload that enters HAI OS through a sense
enters here, and enters `EXTERNAL`.

```
POST /v1/senses/event          X-HAI-Token: <shared local token>
{ "source": "dbus-notify", "kind": "notification",
  "payload": {...}, "urgency": 0.4, "sender": "sam" }
→ 202 {"id": 17, "deduped": false, "taint": "EXTERNAL"}
```

- `source`, `kind`, `payload` (object) and `urgency` (0.0–1.0) are required;
  `sender` is optional and may be null. Anything else is a `400`, and nothing
  is queued.
- The token is the one every sidecar shares, read from `~/.config/hai/token`
  (`HAI_TOKEN_FILE`), sent as `X-HAI-Token`, `X-API-Key` or a bearer. Without
  it every request is a `401` — `sender` sets the R5 trust tier, so an open
  port would be an R5 bypass (Spec 2 rule 5).
- `taint` is stamped by the door, never read off the request: an adapter that
  sends `"taint": "TRUSTED"` still gets `EXTERNAL` (rule 1).
- `GET /healthz` (same token) answers `{"ok": true, "pending": n}`.

Behind it, `SenseQueue` (SQLite at `~/.local/state/hai-senses/queue.db`,
`HAI_SENSES_QUEUE`) is the durable buffer: `append` commits before the door
answers, `lease(limit, lease_s)` hands events to a drainer under a deadline and
`ack(ids)` retires them — an unacked lease is delivered again, so delivery is
at-least-once and a restart loses nothing. A repeat of the same
`(source, kind, hash(payload))` within 60 s returns the first event's id and
queues nothing.

| env | default | |
|---|---|---|
| `HAI_TOKEN_FILE` | `~/.config/hai/token` | the shared local secret |
| `HAI_SENSES_HOST` / `HAI_SENSES_PORT` | `127.0.0.1` / `18702` | where the door listens |
| `HAI_SENSES_QUEUE` | `~/.local/state/hai-senses/queue.db` | the durable queue |

Run it with `uv run hai-senses`; the gate is `./.conductor-check`.

## Adapters (`adapters/`)

`adapters/activitywatch.py` polls the local AW REST API (`:5600`) — the
`afkstatus` bucket for AFK state changes, `currentwindow` for window
activity — and pushes each new event through the door as `source:
"activitywatch"`. It never estimates or fabricates: a poll that can't reach
AW pushes one `degraded` event (edge-triggered, not once per poll) instead
of guessing the gap, and resumes normal polling the moment AW answers again.
Run it with `python -m adapters.activitywatch` (reads the same
`HAI_TOKEN_FILE` / `HAI_SENSES_HOST` / `HAI_SENSES_PORT` as the door).
