# hai-senses

Pronis senses: the ingest daemon (`:18702`, EXTERNAL taint stamped at the door), adapters (D-Bus notifications, ActivityWatch, file watch), the real Matrix channel, and the bridge draining it all onto the OpenJarvis channel bus with the triage score table. Contract: Spec 2 in the vault's `HAI OS Fabric Specs.md`.

Part of Pronis — OpenJarvis (fork: EvolveJarvis) is the core; this is a sidecar. Build-week rules: `hai-os/RULES.md`.

## The ingest door (`:18702`)

One authenticated endpoint. Every payload that enters Pronis through a sense enters here, and enters `EXTERNAL`.

```
POST /v1/senses/event          X-HAI-Token: <shared local token>
{ "source": "dbus-notify", "kind": "notification",
  "payload": {...}, "urgency": 0.4, "sender": "sam" }
→ 202 {"id": 17, "deduped": false, "taint": "EXTERNAL"}
```

- `source`, `kind`, `payload` (object) and `urgency` (0.0–1.0) are required; `sender` is optional and may be null. Anything else is a `400`, and nothing is queued.
- The token is the one every sidecar shares, read from `~/.config/hai/token` (`HAI_TOKEN_FILE`), sent as `X-HAI-Token`, `X-API-Key` or a bearer. Without it every request is a `401` — `sender` sets the R5 trust tier, so an open port would be an R5 bypass (Spec 2 rule 5). Config load refuses a non-loopback `HAI_SENSES_HOST` unless `HAI_SENSES_ALLOW_LAN=1` is also set. It also refuses a token file readable by group or others — `chmod 600` it.
- `taint` is stamped by the door, never read off the request: an adapter that sends `"taint": "TRUSTED"` still gets `EXTERNAL` (rule 1).
- `GET /healthz` (same token) answers `{"ok": true, "pending": n}`.

Behind it, `SenseQueue` (SQLite at `~/.local/state/hai-senses/queue.db`, `HAI_SENSES_QUEUE`) is the durable buffer: `append` commits before the door answers, `lease(limit, lease_s)` hands events to a drainer under a deadline and `ack(ids)` retires them — an unacked lease is delivered again, so delivery is at-least-once and a restart loses nothing. A repeat of the same `(source, kind, hash(payload))` within 60 s returns the first event's id and queues nothing.

| env | default |  |
| --- | --- | --- |
| `HAI_TOKEN_FILE` | `~/.config/hai/token` | the shared local secret |
| `HAI_SENSES_HOST` / `HAI_SENSES_PORT` | `127.0.0.1` / `18702` | where the door listens |
| `HAI_SENSES_QUEUE` | `~/.local/state/hai-senses/queue.db` | the durable queue |

Run it with `uv run hai-senses`; the gate is `./.conductor-check`.

## Adapters (`adapters/`)

`adapters/activitywatch.py` polls the local AW REST API (`:5600`) — the `afkstatus` bucket for AFK state changes, `currentwindow` for window activity — and pushes each new event through the door as `source: "activitywatch"`. It never estimates or fabricates: a poll that can't reach AW pushes one `degraded` event (edge-triggered, not once per poll) instead of guessing the gap, and resumes normal polling the moment AW answers again. Run it with `python -m adapters.activitywatch` (reads the same `HAI_TOKEN_FILE` / `HAI_SENSES_HOST` / `HAI_SENSES_PORT` as the door).

`adapters/watchdog.py` polls file mtimes under configurable roots (`HAI_WATCHDOG_PATHS`, `:`-separated; default the vault and `~/Downloads` — a tree under version control is git's job, not the sweep's) and reports a create/modify/delete only once the change has held unchanged across two consecutive polls, so a file mid-write never emits more than one event. Hidden directories and dotfiles (`.git`, `.obsidian`, a plugin's own `.smart-env/event_logs/`) are never descended into or reported. The payload is the path and its mtime, never the contents. Run it with `python -m adapters.watchdog`.

`adapters/machine.py` reads the box's vitals every 5 s from sysfs and `/proc`, the same readings polybar shows: CPU package temperature, CPU and RAM use, battery level and state, mains or battery, power draw (the battery gauge when draining, the psys RAPL counter on mains) and whether the NVIDIA card is awake. Every poll overwrites the `machine` context file; an event goes through the door only on an edge, as `source: "machine"`:

| kind | when | urgency |
| --- | --- | --- |
| `cpu_hot` / `cpu_cooled` | package temp reaches `HAI_MACHINE_CPU_HOT_C` (90) / falls 10 °C under it | 0.6 / 0.2 |
| `memory_high` / `memory_ok` | RAM use reaches `HAI_MACHINE_RAM_HIGH_PCT` (90) / falls 10 points under it | 0.5 / 0.2 |
| `battery_low` | draining and at or under `HAI_MACHINE_BATTERY_LOW_PCT` (15); plugging in clears it | 0.6 |
| `on_battery` / `on_mains` | the power source changed | 0.4 / 0.3 |
| `gpu_awake` / `gpu_asleep` | the NVIDIA card's runtime power state changed | 0.2 |

Every urgency sits under the react band, so a machine event is shown in the cockpit's Senses table and never wakes the agent. A reading the box does not offer (no battery, no NVIDIA card, a root-only RAPL counter) is left out of both, and the GPU's temperature is never read, since `nvidia-smi` wakes the card. Run it with `python -m adapters.machine`.

## The channel bridge and triage (`bridge` extra)

`hai_senses.channel` registers a `senses` channel in OpenJarvis's `ChannelRegistry` from this side — the engine gains it with no edit to its own tree. Point the engine at it:

```toml
[plugins]
modules = ["hai_senses.plugin"]
```

`connect()` starts a daemon thread that drains the queue on its own, the way upstream expects a channel to behave once connected; `disconnect()` stops and joins it. `SensesChannel.drain()` leases a batch off the C1 queue, publishes each event on the event bus as `CHANNEL_MESSAGE_RECEIVED`, hands the channel handlers only what triage says to act on, then acks only the ones whose handlers all succeeded — so a crash mid-batch, or a handler that raises, replays instead of losing. A handler that raises on every attempt is not retried forever: after three failed deliveries the event is acked anyway and the drop is logged with its id. Once a minute, and on the first pass after a start, the drain loop purges acked rows older than the dedup window, so a notification's text is not kept once it has been delivered. The taint the door stamped rides in `metadata["taint"]`; `trust` stays empty, because `sender` on a sense event is EXTERNAL content and never a tier. The channel is read-only: `send()` refuses.

The channel scores before it delivers: `_deliver` runs the change gate and the triage table it owns (`table=` and `gate=` constructor kwargs, the shipped defaults otherwise) and publishes one `sense_triage_decided` for every event that gets a decision. Only a `react` or an `escalate` reaches the registered handlers, and it reaches them as one plain sentence — the triage reason plus the payload as `key: value` pairs, never the raw JSON — because upstream's bridge feeds a handler's message straight to the agent as a user turn. A drop, an acknowledge, or a no-change tick the gate answered is handled by triage and acked with no handler woken, while the bus still carries every event with its JSON content and full metadata. The cockpit's Senses table reads only the `sense_triage_decided` events, which the engine's `/v1/agents/events` socket forwards; the message events stay off that socket.

`attach_triage(bus)` subscribes that same score table (PRD R9) to a bus this side does not fill — the plugin path no longer needs it, and attaching it to the channel's own bus answers every event twice. Either way the decision carries the band, the score, the threshold it met and a one-sentence machine-written reason:

```
dbus-notify/notification scored 0.05, under the 0.35 acknowledge threshold for
dbus-notify, so it is dropped.
```

| band          | score |                           |
| ------------- | ----- | ------------------------- |
| `drop`        | 0.10  | below the acknowledge bar |
| `acknowledge` | 0.35  | recorded, no action       |
| `react`       | 0.65  | acted on                  |
| `escalate`    | 0.90  | surfaced to the owner     |

Per-source overrides sit on top (`TriageTable.per_source`): ambient telemetry — `activitywatch`, `watchdog` — needs a higher bar to act on and gets an `escalate` threshold above 1.0, which no score can reach, so a sense cannot escalate itself by claiming `urgency: 1.0`.

Both paths sit a `ChangeGate` (`hai_senses.change_gate`) in front of the score table — nanoclaw's zero-token principle applied to the live stream: a no-change tick from a source with a configured `SourcePolicy` (payload fields to ignore, an interval to dedup across — longer than the queue's own 60s window — a rate window and threshold) is answered in plain code and never reaches `table.decide`, so nothing downstream of triage wakes for it. A rate spike is never suppressed; it still reaches triage, carrying `spike: true` on the decision instead. A source with no policy configured is never throttled — only `activitywatch` and `watchdog` get one by default, same sources the triage table already treats as ambient.

The bridge needs the engine, so it lives behind the `bridge` extra pointing at the EvolveJarvis worktree beside this repo (`../.wt/evolve`); the door and most adapters stay stdlib-only — `dbus_notify` is the one exception, needing `jeepney` for D-Bus.

`adapters/dbus_notify.py` watches the session bus for `org.freedesktop.Notifications.Notify` calls via `BecomeMonitor` — a read-only monitor, never the notification server itself — and forwards each toast to the door with an urgency lifted from the notification's own `urgency` hint (0/1/2 → 0.2/0.5/1.0). Run with `uv run python adapters/dbus_notify.py`.

A notification from a desktop messenger app (Signal, Slack, Element and so on) keeps its app name, but its summary becomes "New message" and its body is emptied, both in the event sent to the door and in `system.json`, so chat text never reaches the engine or a cloud model. The app list is the comma-separated `HAI_SENSES_MESSENGER_APPS` (matched case-insensitively); unset, it covers the common Linux chat clients, and setting it replaces that list entirely.

## The real Matrix channel (`matrix/`)

`matrix.channel.MatrixNioChannel` registers a `matrix-nio` channel in OpenJarvis's `ChannelRegistry` from this side, the same zero-upstream-edit pattern C5 (`hai_senses.channel.SensesChannel`) uses for `senses`:

```toml
[plugins]
modules = ["hai_senses.plugin", "matrix.plugin"]
```

It registers under `matrix-nio`, not `matrix` — upstream's own `channels` package already auto-imports a send-only `matrix` stub (httpx, no sync loop, no inbound messages) the moment anything imports `openjarvis.channels`, and `ChannelRegistry.register` raises on a duplicate key. A distinct id is how this coexists with that stub instead of breaking the import for every channel.

Unlike `senses`, this channel is a real two-way client: `connect()` logs in with `restore_login` (no password flow — pairing a login is the owner's step, see `hai-texting/docs/compose.yaml`) and runs `AsyncClient.sync_forever()` on its own thread and event loop. Every inbound `m.room.message` is delivered to registered handlers and published as `CHANNEL_MESSAGE_RECEIVED`, stamped `taint: EXTERNAL` unconditionally — a Matrix event is external content by the same house rule the senses door applies (Spec 2 rule 1). The sender's Matrix user id is resolved to a trust tier through upstream's own `[channel.identity]` map (`openjarvis.security.trust`), never a second copy of that logic here; passing no `config` leaves every sender unresolved, same as upstream does with the feature off.

`send()` is the engine's `channel_send` sink (`openjarvis.security.taint.EXTERNAL_SINKS`): EXTERNAL content driving it needs an approval on top of the usual checks, but that enforcement lives at the tool-dispatch layer (E1) and is out of scope here — this method does the `room_send` unconditionally once it is actually reached, same as upstream's `matrix` stub.

| env                   |                                          |          |
| --------------------- | ---------------------------------------- | -------- |
| `MATRIX_HOMESERVER`   | full URL, e.g. `https://hai.example.org` | required |
| `MATRIX_USER_ID`      | `@hai-senses:hai.example.org`            | required |
| `MATRIX_ACCESS_TOKEN` | the bot account's own token              | required |
| `MATRIX_DEVICE_ID`    | default `hai-senses-matrix`              |          |

Needs the engine (`ChannelRegistry`, `security.trust`), so it lives behind the `matrix` extra along with `matrix-nio`. Tests (`tests/test_matrix_channel.py`) drive a real `nio.AsyncClient` against a loopback `aiohttp.web` fake homeserver — no real homeserver, no real credentials. `hai-texting/docs/compose.yaml` (the Matrix hub moved to `hai-texting`, D.73) is the reference stack this channel talks to: a Tuwunel homeserver plus mautrix-whatsapp/mautrix-signal bridges, every credential a placeholder — generating each bridge's registration and pairing a real login are the owner's step, not something a task should script.

## The desktop senses addon (`addons/sources`)

The ActivityWatch poller, the file watchdog and the D-Bus notification monitor are the `senses-sources` addon: a `hai-addon.toml` with their three systemd units, off in a fresh install and kept on for every box that ran them before. The machine-vitals adapter stays core, because the status panel reads its `machine` context file.

## Background slot gates (`adapters/dream_gate.*`)

Two cheap, independent checks a scheduler runs before paying for a dream-tick agent turn (Blueprint §Background: the AFK gate the field survey found nowhere, plus nanoclaw's zero-token change gate).

`adapters/dream_gate.sh` costs a `stat()` and nothing else: it compares the senses queue db's mtime+size against a marker file from the last tick and answers `{"wakeAgent": false, ...}` the instant nothing has arrived since, before any network call is even considered. Run it first; only call the AFK check below once it answers `true`. Configurable via `HAI_SENSES_QUEUE` and `HAI_DREAM_GATE_MARKER` (defaults under `~/.local/state/hai-senses/`).

## Runtime-context contract (`hai_senses.context_files`)

Alongside the queue, C2/C3/C4 each maintain a small current-state file under one directory (`~/.local/state/hai-senses/context/`, `HAI_CONTEXT_DIR`), so R4's dispatch briefing reads one ordered set of files instead of querying every sense:

| file | written by | budget |
| --- | --- | --- |
| `active_window.json` | activitywatch (currentwindow bucket) | 60 tokens |
| `activity.json` | activitywatch (afkstatus bucket) | 40 tokens |
| `system.json` | dbus-notify (latest desktop notification) | 120 tokens |
| `workspace.json` | watchdog (recent settled file changes) | 200 tokens |
| `machine.json` | machine (CPU temp and load, RAM, battery, power, GPU awake) | 60 tokens |
| `network.json` | activitywatch (is AW itself reachable) | 40 tokens |

`context_files.write_state(name, state)` overwrites the file atomically and stamps `written_at`; a payload over its token budget (~4 bytes/token) is replaced with a `{"truncated": true}` marker rather than written oversized or half-written. Adapters call `write_state_safe`, which logs and swallows an OSError instead of letting a stale or unwritable context directory break the sense's real job of forwarding the event to the ingest door.

`context_files.read_context()` is the reader R4 calls: it returns every file present, in `READ_PRIORITY` order (`active_window`, `activity`, `system`, `workspace`, `machine`, `network` — what the owner is doing right now outranks background telemetry) and silently skips a file no adapter has written yet, same house rule as the senses themselves: absence is never fabricated as empty.

The accessibility tree (AT-SPI) is the documented future source for window _content_ — nothing in this repo builds it, so `active_window.json` stays title-only until it lands.

`adapters/dream_gate.py`'s `away_for_at_least(aw_url, minutes)` answers whether the owner has been AFK long enough to run background work, off the same `afkstatus` bucket the ActivityWatch adapter polls. Same house rule as every sense (R12): it never guesses — AW unreachable, or no afk bucket yet, answers `None`, which a caller must treat as "do not run", never as "away". **The live AW check only works outside a sandboxed child**: a sandboxed test run gets its own network namespace and cannot reach `:5600` even when AW is healthy, so `tests/test_dream_gate.py` exercises it against a fake AW server instead — the real check against the live daemon has to run unsandboxed.
