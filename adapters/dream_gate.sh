#!/bin/sh
# nanoclaw-style zero-token gate for the Background slot's dream tick: a
# stat() on the queue db, nothing else, so a scheduler can call this every
# tick without ever paying for a model turn when there is nothing to do.
# Companion is dream_gate.py's AFK check — that one costs a network round
# trip to AW, so it is only worth running once this gate says something moved.
set -eu

QUEUE_DB="${PRONIS_SENSES_QUEUE:-${HAI_SENSES_QUEUE:-$HOME/.local/state/hai-senses/queue.db}}"
MARKER="${PRONIS_DREAM_GATE_MARKER:-${HAI_DREAM_GATE_MARKER:-$HOME/.local/state/hai-senses/dream_gate.marker}}"

if [ ! -f "$QUEUE_DB" ]; then
  echo '{"wakeAgent": false, "reason": "no queue db yet"}'
  exit 0
fi

mkdir -p "$(dirname "$MARKER")"

# mtime:size, not a hash of the db: the queue only ever appends or is acked,
# and this gate can't afford to open it to compute anything stronger.
stamp=$(stat -c '%Y:%s' "$QUEUE_DB" 2>/dev/null || stat -f '%m:%z' "$QUEUE_DB")
last=$(cat "$MARKER" 2>/dev/null || echo "")

if [ "$stamp" = "$last" ]; then
  echo '{"wakeAgent": false, "reason": "queue unchanged since last tick"}'
  exit 0
fi

printf '%s' "$stamp" > "$MARKER"
echo '{"wakeAgent": true, "reason": "queue changed since last tick"}'
