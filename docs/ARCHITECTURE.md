# senses — ARCHITECTURE

## What it owns

Spec 2: the door everything the machine notices comes through. One authenticated POST on `:18702`, taint stamped at the door, a durable queue behind it, a triage score per event, and the local adapters that push into it — ActivityWatch, session-bus notifications, a file watchdog. It also owns the `senses` channel that drains the queue onto the OpenJarvis bus, and the runtime-context files the adapters keep current.

Callers do their own work: a source polls itself and POSTs. The door never reaches out to fetch anything, and never decides what an event means beyond its triage band.

## Contract

- Spec: Spec 2 — ingest, `EXTERNAL` taint stamped at the door, durable queue (rule 2), shared local token (rule 5).
- Port: `127.0.0.1:18702`, the ingest door.
- Auth: the shared local token, checked by `auth.py`, same as every sidecar port.

## How it enters OpenJarvis

`[plugins] modules = ["senses.plugin"]` plus `[channel] enabled = true, default_channel = "senses"` — registering `ChannelRegistry` key `senses`.

Not yet importable from the gateway venv. The decided fix is a `PYTHONPATH` drop-in naming `senses/src`, never installing the sidecar into that venv. `matrix.plugin` stays out of `modules` for the same reason: it lives outside `src/`.

## Seams

| seam | direction | contract |
| --- | --- | --- |
| ingest door | in | one authenticated POST; the event shape is `event.py`, and the taint is stamped here, not by the sender. A fake source only needs the token and that shape. |
| durable queue | out | `queue.py` — Spec 2 rule 2. Survives a restart; the channel drains it, the door never blocks on it. |
| `ChannelRegistry` | out | `channel.py` under key `senses`; register+create asserted by `pronis/machine/contracts/`. |
| adapters | in | each polls its own source and POSTs through the door. `change_gate.py` is the daemon's zero-token filter in front of them. |
| runtime context | out | `context_files.py` — small current-state files other lanes read. |
| dream gate | out | `adapters/dream_gate.py` — the AFK gate `pronis/background/dream_tick.py` asks before a dream tick. |
| health checks | in | `checks/` — a `Check` subclass returns numbers and names their lines; `health.py` does the rest. Run by `adapters/machine.py` on the vitals it already read. |
| health routes | out | `GET /v1/senses/health`, `POST .../settings`, `POST .../alerts`, for the `surface` token only. The door reads what the runner wrote in `health.db`; it writes only `senses.json` and the person's word on an alert. |
| Matrix | in/out | `matrix/channel.py` on matrix-nio, registered into upstream's `ChannelRegistry`; go/no-go still open. |

## Modules

| path | what it is |
| --- | --- |
| `src/senses/ingest.py` | the door on `:18702` — one authenticated POST, tainted, queued |
| `src/senses/event.py` | the wire shape of a sense event, and the taint stamped at the door |
| `src/senses/queue.py` | the durable local queue (Spec 2 rule 2) |
| `src/senses/channel.py` | the `senses` channel: the queue drained onto the OpenJarvis bus |
| `src/senses/triage.py` | the triage score table (PRD R9) — one band per event, one sentence saying why |
| `src/senses/change_gate.py` | per-source change detection, the zero-token filter |
| `src/senses/context_files.py` | the runtime-context contract |
| `src/senses/auth.py` | shared-local-token check (Spec 2 rule 5) |
| `src/senses/config.py` | environment plus the one shared secret file |
| `src/senses/plugin.py` | the module name the plugin loader imports |
| `src/senses/checks/` | the check contract and the core checks: disk, memory, heat, services, web door |
| `src/senses/health.py` | runs the checks, holds numbers against their lines, keeps the alerts; the panel's view |
| `src/senses/history.py` | `health.db`: minutes, hours, the normal range, alerts |
| `src/senses/settings.py` | `~/.config/pronis/senses.json`, the only writer of it |
| `adapters/machine.py` | the machine vitals, and the loop the health checks run in |
| `adapters/dream_gate.py` | the AFK gate for the background dream tick |
| `matrix/channel.py`, `matrix/plugin.py` | the real Matrix channel, held out of `modules` |

## Gate

`./.conductor-check` — `uv sync --locked`, `ruff check .`, `pytest tests`, then a dirty-tree check. Closes with `OK: ruff pytest`.

## What breaks it

- A `ChannelRegistry` rename in the fork behind `channel.py`.
- Installing this sidecar into the gateway venv instead of adding the `PYTHONPATH` drop-in: the decided fix is the drop-in, and the other shape has been rejected.
- `matrix.plugin` being added to `[plugins] modules` while it lives outside `src/` — the loader cannot import it from there.
- ActivityWatch down: `curl` exit 7. The adapter must report that, never estimate the events it did not get.
- The token file absent: every POST is 401 and the door is silent, not loud.

## Decisions

`BATCH.md` — the batch reports, including the Matrix stack go/no-go still open on review day.
