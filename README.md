# senses

Pronis senses: the ingest daemon (`:18702`, EXTERNAL taint stamped at the door), adapters (D-Bus notifications, ActivityWatch, file watch), the real Matrix channel, and the bridge draining it all onto the OpenJarvis channel bus with the triage score table. Contract: Spec 2 in the vault's `HAI OS Fabric Specs.md`.

Part of Pronis — OpenJarvis (fork: engine) is the core; this is a sidecar. Build-week rules: `pronis/RULES.md`.

## The ingest door (`:18702`)

One authenticated endpoint. Every payload that enters Pronis through a sense enters here, and enters `EXTERNAL`.

```
POST /v1/senses/event          X-Pronis-Token: <shared local token>
{ "source": "dbus-notify", "kind": "notification",
  "payload": {...}, "urgency": 0.4, "sender": "sam" }
→ 202 {"id": 17, "deduped": false, "taint": "EXTERNAL"}
```

- `source`, `kind`, `payload` (object) and `urgency` (0.0–1.0) are required; `sender` is optional and may be null. Anything else is a `400`, and nothing is queued.
- The token is the one every sidecar shares, read from `~/.config/pronis/token` (`PRONIS_TOKEN_FILE`), sent as `X-Pronis-Token`, `X-API-Key` or a bearer. Without it every request is a `401` — `sender` sets the R5 trust tier, so an open port would be an R5 bypass (Spec 2 rule 5). Config load refuses a non-loopback `PRONIS_SENSES_HOST` unless `PRONIS_SENSES_ALLOW_LAN=1` is also set. It also refuses a token file readable by group or others — `chmod 600` it.
- `taint` is stamped by the door, never read off the request: an adapter that sends `"taint": "TRUSTED"` still gets `EXTERNAL` (rule 1).
- `GET /healthz` (same token) answers `{"ok": true, "pending": n}`.

Behind it, `SenseQueue` (SQLite at `~/.local/state/pronis/senses/queue.db`, `PRONIS_SENSES_QUEUE`) is the durable buffer: `append` commits before the door answers, `lease(limit, lease_s)` hands events to a drainer under a deadline and `ack(ids)` retires them — an unacked lease is delivered again, so delivery is at-least-once and a restart loses nothing. A repeat of the same `(source, kind, hash(payload))` within 60 s returns the first event's id and queues nothing.

| env | default |  |
| --- | --- | --- |
| `PRONIS_TOKEN_FILE` | `~/.config/pronis/token` | the shared local secret |
| `PRONIS_SENSES_HOST` / `PRONIS_SENSES_PORT` | `127.0.0.1` / `18702` | where the door listens |
| `PRONIS_SENSES_QUEUE` | `~/.local/state/pronis/senses/queue.db` | the durable queue; a box that has not run setup still reads `~/.local/state/hai-senses/` |

Run it with `uv run pronis-senses`; the gate is `./.conductor-check`.

## Adapters (`adapters/`)

The ActivityWatch, watchdog and D-Bus notification adapters live in the `senses-sources` addon repo; what stays here is the machine-vitals adapter and the dream gate.

`adapters/machine.py` reads the box's vitals every 5 s from sysfs and `/proc`, the same readings polybar shows: CPU package temperature, CPU and RAM use, battery level and state, mains or battery, power draw (the battery gauge when draining, the psys RAPL counter on mains) and whether the NVIDIA card is awake. Every poll overwrites the `machine` context file; an event goes through the door only on an edge, as `source: "machine"`:

| kind | when | urgency |
| --- | --- | --- |
| `cpu_hot` / `cpu_cooled` | package temp reaches `PRONIS_MACHINE_CPU_HOT_C` (90) / falls 10 °C under it | 0.6 / 0.2 |
| `memory_high` / `memory_ok` | RAM use reaches `PRONIS_MACHINE_RAM_HIGH_PCT` (90) / falls 10 points under it | 0.5 / 0.2 |
| `battery_low` | draining and at or under `PRONIS_MACHINE_BATTERY_LOW_PCT` (15); plugging in clears it | 0.6 |
| `on_battery` / `on_mains` | the power source changed | 0.4 / 0.3 |
| `gpu_awake` / `gpu_asleep` | the NVIDIA card's runtime power state changed | 0.2 |

Every urgency sits under the react band, so a machine event is shown in the cockpit's Senses table and never wakes the agent. A reading the box does not offer (no battery, no NVIDIA card, a root-only RAPL counter) is left out of both, and the GPU's temperature is never read, since `nvidia-smi` wakes the card. Run it with `python -m adapters.machine`.

## Health checks (`senses.checks`, `senses.health`)

The machine adapter also runs the health checks: each reads a few numbers, the runner holds them against their lines, and a line crossed for long enough opens an alert. Code decides all of it; no model is involved. Each check reads in its own thread with a time limit, so one that hangs is shown as not answering and delays nothing else.

| check | reads | warns at | critical at |
| --- | --- | --- | --- |
| `disk` | free space per disk, days until full, NVMe temperature | under 10% free | under 5% or 10 GB, or full within 3 days |
| `memory` | available RAM and swap, time every program stood still, programs closed by earlyoom or the kernel | RAM under 15% and swap under 20% for a minute | a program closed, or 10% of a minute stalled |
| `heat` | processor temperature and load | 90 °C for 2 minutes | 95 °C for 2 minutes |
| `services` | Pronis units stopped or restarting, errors each logged in an hour, memory each holds from 1 GB up (RAM and swap; not the ones that run a model or a background job) | down for a minute, 100 errors, or 3 GB held for 10 minutes | down for 10 minutes, or 5 GB held for 10 minutes |
| `graphics` | an awake NVIDIA card's temperature, use and memory; an Intel chip's use | 87 °C for 2 minutes | 93 °C for 2 minutes |
| `network` | delay and lost packets to the router and to one outside address, link speed, Wi-Fi signal | 3% lost for 11 minutes, or 3 times the usual delay for 5 | no connection for 2 minutes |
| `speed`, off by default | a download and an upload once a day, up to three times a day until five results exist | half the usual, twice in a row | none |
| `traffic` | bytes in and out, a Mysterium node's visitors left out | 10 times the usual for half an hour | none |
| `crashes` | installed programs that crashed in 24 hours, from systemd-coredump's journal (one in a container or in a home folder is only counted), and a start before this one that ended without a shutdown | one program 3 times, or such a start | none |
| `web` | on only while `~/.config/pronis/web.json` says so: the site's two units, certificate days left, the domain's `A` record against the public address, requests turned away per hour by reason, scanner probes per hour apart from them, 429s from the busiest address, sign-ins and failed ones today (counts only, never an address or email) | certificate under 14 days; 10 times the usual turned away, or 10 times the usual probes, for 10 minutes (200 an hour before a usual is learned); 100 429s from one address in 10 minutes; 5 failed sign-ins in a day | certificate under 3 days; the domain's address wrong for 10 minutes |

The percentage and days lines of `disk` count only while less than 100 GB is free, the 10 GB line only while less than 10% is, and a partition under 20 GB gets no days. A limit moved to alert sooner than the shipped one counts without such a second condition. A number this computer cannot give is left out, never guessed. `PRONIS_MACHINE_RAM_HIGH_PCT` and `PRONIS_MACHINE_CPU_HOT_C`, when set, move the memory and heat warnings too.

An alert clears once its number is back past the line by a margin, or once the check has answered without that number for 5 minutes. A check that gets no answer leaves its alert standing. It is notified when it opens and when it turns critical, then at most every 6 hours (disk, service errors and service memory: every 24). One that comes back within an hour of ending keeps that wait; after a longer quiet it is notified anew (a check can ask for a longer time than an hour with `again_s`). More than three new ones of one kind are a single notice. Snoozed or expected, it stays quiet up to the level it had, so a warning waved away still speaks up once critical.

**To add a check,** subclass `senses.checks.Check`: an `id`, a `title`, its `metrics`, its `rules` and a `read(ctx)` that returns one `Reading` per disk, service or container it looked at. Holding, clearing, reminders, history and the panel row come with it.

**Another package adds its checks** with a module that has a `checks()` function returning them. `PRONIS_SENSES_CHECKS` names such modules, separated by spaces, and they have to be on the runner's `PYTHONPATH`; the composition sets both for an enabled addon that has a `[senses]` table. A module that cannot be loaded is shown in the panel with the reason and stops no other. A check that sets `picks` gets a switch for each thing it lists (`settings.picked`), and `ctx.expected` says which of its open alerts the person called expected.

An alert is shown as a notice by the program in `PRONIS_SENSES_NOTIFY` (the composition's unit names its `machine/notify.py`); without one, alerts are only in the panel.

`memory` and `heat` name what a terminal tab can be using too much of (`blames`). The cockpit finds the tab and, only where `"tell": true` is set for that check, sends it a message by itself. This service only keeps the switch, which is off by default.

Settings are in `~/.config/pronis/senses.json` (`PRONIS_SENSES_SETTINGS`), read at every poll: `{"checks": {"disk": {"on": true, "limits": {"free_pct": {"warn": 8}}}}}`. `"own"` in the same file adds checks of this computer's own (a unit, a container, a web address or a command), described on the help page (pronis `docs/desktop-senses.md`). A file that is not valid JSON is reported in the panel and never written over; the settings read before it stay in force.

The history is `~/.local/state/pronis/senses/health.db` (`PRONIS_SENSES_HEALTH`), on this computer only: one row a minute for 14 days, hourly means for a year. While the file cannot be opened (a full disk), the checks run and notify from memory and move to it once it opens. Normal is the median and spread for the same hour of the same kind of day (weekday or weekend) over eight weeks, and is marked as learning until 14 days are in.

Three routes on the door serve the cockpit's panel, and only the `surface` token opens them (the shared token on a box that has no per-caller tokens yet):

- `GET /v1/senses/health`: every check with its numbers, lines, last 24 hours and normal, then the alerts.
- `POST /v1/senses/health/settings` `{"check", "on", "limits", "tell"}`: switches a check, moves a line it already has, or switches `tell`. It cannot add a check or a command.
- `POST /v1/senses/health/alerts` `{"key", "action", "hours"}`: `snooze`, `expected` or `undo`, for an open alert.

## The channel bridge and triage (`bridge` extra)

`senses.channel` registers a `senses` channel in OpenJarvis's `ChannelRegistry` from this side — the engine gains it with no edit to its own tree. Point the engine at it:

```toml
[plugins]
modules = ["senses.plugin"]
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

Both paths sit a `ChangeGate` (`senses.change_gate`) in front of the score table — nanoclaw's zero-token principle applied to the live stream: a no-change tick from a source with a configured `SourcePolicy` (payload fields to ignore, an interval to dedup across — longer than the queue's own 60s window — a rate window and threshold) is answered in plain code and never reaches `table.decide`, so nothing downstream of triage wakes for it. A rate spike is never suppressed; it still reaches triage, carrying `spike: true` on the decision instead. A source with no policy configured is never throttled — only `activitywatch` and `watchdog` get one by default, same sources the triage table already treats as ambient.

The bridge needs the engine, so it lives behind the `bridge` extra pointing at the engine worktree beside this repo (`../.wt/evolve`); the door and most adapters stay stdlib-only — `dbus_notify` is the one exception, needing `jeepney` for D-Bus.

A notification from a desktop messenger app (Signal, Slack, Element and so on) keeps its app name, but its summary becomes "New message" and its body is emptied, both in the event sent to the door and in `system.json`, so chat text never reaches the engine or a cloud model. The app list is the comma-separated `PRONIS_SENSES_MESSENGER_APPS` (matched case-insensitively); unset, it covers the common Linux chat clients, and setting it replaces that list entirely.

## The real Matrix channel (`matrix/`)

`matrix.channel.MatrixNioChannel` registers a `matrix-nio` channel in OpenJarvis's `ChannelRegistry` from this side, the same zero-upstream-edit pattern C5 (`senses.channel.SensesChannel`) uses for `senses`:

```toml
[plugins]
modules = ["senses.plugin", "matrix.plugin"]
```

It registers under `matrix-nio`, not `matrix` — upstream's own `channels` package already auto-imports a send-only `matrix` stub (httpx, no sync loop, no inbound messages) the moment anything imports `openjarvis.channels`, and `ChannelRegistry.register` raises on a duplicate key. A distinct id is how this coexists with that stub instead of breaking the import for every channel.

Unlike `senses`, this channel is a real two-way client: `connect()` logs in with `restore_login` (no password flow — pairing a login is the owner's step, see `texting/docs/compose.yaml`) and runs `AsyncClient.sync_forever()` on its own thread and event loop. Every inbound `m.room.message` is delivered to registered handlers and published as `CHANNEL_MESSAGE_RECEIVED`, stamped `taint: EXTERNAL` unconditionally — a Matrix event is external content by the same house rule the senses door applies (Spec 2 rule 1). The sender's Matrix user id is resolved to a trust tier through upstream's own `[channel.identity]` map (`openjarvis.security.trust`), never a second copy of that logic here; passing no `config` leaves every sender unresolved, same as upstream does with the feature off.

`send()` is the engine's `channel_send` sink (`openjarvis.security.taint.EXTERNAL_SINKS`): EXTERNAL content driving it needs an approval on top of the usual checks, but that enforcement lives at the tool-dispatch layer (E1) and is out of scope here — this method does the `room_send` unconditionally once it is actually reached, same as upstream's `matrix` stub.

| env |  |  |
| --- | --- | --- |
| `MATRIX_HOMESERVER` | full URL, e.g. `https://matrix.example.org` | required |
| `MATRIX_USER_ID` | `@senses:matrix.example.org` | required |
| `MATRIX_ACCESS_TOKEN` | the bot account's own token | required |
| `MATRIX_DEVICE_ID` | default `hai-senses-matrix` |  |

Needs the engine (`ChannelRegistry`, `security.trust`), so it lives behind the `matrix` extra along with `matrix-nio`. Tests (`tests/test_matrix_channel.py`) drive a real `nio.AsyncClient` against a loopback `aiohttp.web` fake homeserver — no real homeserver, no real credentials. `texting/docs/compose.yaml` (the Matrix hub moved to `texting`, D.73) is the reference stack this channel talks to: a Tuwunel homeserver plus mautrix-whatsapp/mautrix-signal bridges, every credential a placeholder — generating each bridge's registration and pairing a real login are the owner's step, not something a task should script.

## The desktop senses addon (`senses-sources`)

The ActivityWatch poller, the file watchdog and the D-Bus notification monitor are the `senses-sources` addon, a repo of its own (`senses-sources`, proprietary, off in a fresh install and kept on for every box that ran them before). Its three units run this repo's interpreter with that checkout as the working directory. The machine-vitals adapter stays core, because the status panel reads its `machine` context file.

## Background slot gates (`adapters/dream_gate.*`)

Two cheap, independent checks a scheduler runs before paying for a dream-tick agent turn (Blueprint §Background: the AFK gate the field survey found nowhere, plus nanoclaw's zero-token change gate).

`adapters/dream_gate.sh` costs a `stat()` and nothing else: it compares the senses queue db's mtime+size against a marker file from the last tick and answers `{"wakeAgent": false, ...}` the instant nothing has arrived since, before any network call is even considered. Run it first; only call the AFK check below once it answers `true`. Configurable via `PRONIS_SENSES_QUEUE` and `PRONIS_DREAM_GATE_MARKER` (defaults under `~/.local/state/pronis/senses/`).

## Runtime-context contract (`senses.context_files`)

Alongside the queue, C2/C3/C4 each maintain a small current-state file under one directory (`~/.local/state/pronis/senses/context/`, `PRONIS_CONTEXT_DIR`), so R4's dispatch briefing reads one ordered set of files instead of querying every sense:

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
