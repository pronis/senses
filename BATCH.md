# Batch reports — hai-senses

## Senses batch C (2026-09-04)

### What landed

| Slot | Commit | What it is |
| --- | --- | --- |
| C1 | `1a2cd9e` | Ingest door on `:18702` — shared-token auth before the body is read, `EXTERNAL` taint stamped as a constant, SQLite queue with lease/ack and 60 s dedup on `(source, kind, sha256(payload))` |
| C2 | `08be00e` | ActivityWatch adapter — polls `afkstatus`/`currentwindow`, one edge-triggered `degraded` event instead of a guessed gap |
| C3 | `159dc91` | Watchdog adapter — configurable roots, two-cycle debounce, path + mtime only, never content |
| C4 | `7b60e15` | D-Bus notify adapter — `BecomeMonitor` on `org.freedesktop.Notifications`, urgency hint → 0.0–1.0, bus-owning test driver |
| C5 | `7c63506` | `senses` channel on the OpenJarvis bus (zero upstream edits) + the R9 triage table: four bands, per-source overrides, one machine-written sentence per decision |
| C6 | `7528140` | Dream-tick gates — `dream_gate.sh` (stat on the queue db, zero tokens) and `away_for_at_least()` (AFK, answers `None` rather than guessing) |
| C7 | `8e1c69f` | Per-source change gate in front of triage — ignore-keys, `min_interval_s` dedup past the queue's 60 s, spike marker never suppressed |
| C8 | `1bf95fa` | Runtime-context contract — five budgeted current-state files under `HAI_CONTEXT_DIR`, `read_context()` in `READ_PRIORITY` order |
| C9 | `b12cff3` | Real Matrix channel on matrix-nio — `restore_login` + `sync_forever`, `EXTERNAL` taint, upstream's `[channel.identity]` map, `channel_send` sink |

Gate at the end of the batch: `OK: ruff pytest`, 136 passed / 1 skipped.

Every task's own observable was re-run at this HEAD and holds:
`test_ingest.py` 22, `test_queue.py` 9, `test_activitywatch.py` 11,
`test_watchdog.py` 8, `test_dbus_notify.py` 8 + 1 skipped, `test_channel.py` 18,
`test_triage.py` 15, `test_dream_gate.py` 6, `test_dream_gate_sh.py` 4,
`test_change_gate.py` 9, `test_context_files.py` 8, `test_matrix_channel.py` 14.

### What this batch adds

`tests/test_batch_integration.py` — the cross-slot proof, not covered by any
single task's tests: one synthetic event from each adapter travels its real code
path through the token-guarded door (401 without the token), out of the C1 queue
onto the bus, past the C7 change gate, into the C5 table, and lands with a band,
a score and a one-sentence reason; both C6 gates block once and pass once; every
C8 context file the adapters write is within its budget and reads back in
priority order.

### What stays unverified, and why

- **The D-Bus end-to-end test** (`test_dbus_notify.py::test_a_real_toast_is_monitored_and_forwarded`)
  skips wherever `AF_UNIX` is blocked, which every conductor sandbox is. Its
  assertion was re-checked by reading the path instead: the driver sends
  `{"urgency": ("y", 2)}` and `_URGENCY_HINT[2] == 1.0`, and the mapping itself
  is covered by unit tests that do run. The unsandboxed gate runs the real one.
- **The AFK gate against a live ActivityWatch.** Tests drive a fake AW server;
  a sandboxed call has its own network namespace and cannot reach the real
  `:5600`. First real reading is the owner's, from the runbook.
- **The Matrix channel against a real homeserver.** Tests mock HTTP through
  `aioresponses`; login, bridge registration and pairing need credentials.
- **The ingest door on the real `:18702`,** and both adapters against the real
  desktop: everything here binds port 0 in-process.

### What later batches may rely on

- `POST /v1/senses/event` on `:18702`, `X-HAI-Token` from `~/.config/hai/token`,
  taint always `EXTERNAL`. A 202 means queued and durable.
- `hai_senses.channel.SensesChannel` (channel id `senses`, read-only) and
  `attach_triage(bus)` publishing `sense_triage_decided` with
  `action / score / threshold / reason / taint / spike`.
- `hai_senses.context_files.read_context()` as R4's single ordered read of
  current desktop state; budgets in `BUDGET_TOKENS`, oversized payloads replaced
  by a `truncated` marker, never written over budget.
- `adapters/dream_gate.sh` as the Background slot's zero-token pre-check, and
  `away_for_at_least()` as the AFK verdict — `None` means "do not run the tick".
- One escalation contract still holds: this lane only *scores*; the can /
  learn-first / escalate verdict stays R4's.

### Decisions only the owner can take

- **Matrix stack go/no-go**: `docs/compose.yaml` (Tuwunel + mautrix-whatsapp /
  -signal) is a reference with placeholder credentials. Standing it up, the
  bridge registration files and the WhatsApp/Signal pairing are manual and need
  his devices.
- **Which paths the watchdog actually watches** in real use — the default roots
  (vault, `~/Downloads`, `~/Documents/GitHub`) are a guess about his habits.
- **Whether ambient senses may ever escalate.** The table currently sets
  `escalate: 1.01` for `activitywatch` and `watchdog`, i.e. never; that is a
  policy call, not a threshold to tune.
- **Whether triage scores stay equal to adapter urgency.** Today the band is
  chosen from the urgency the adapter stamped; a real scorer (content, sender
  trust, time of day) is a later slot and needs his shape for it.
