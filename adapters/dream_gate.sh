#!/bin/sh
# nanoclaw-style zero-token gate for the Background slot's dream tick: a
# stat() on the queue db, nothing else, so a scheduler can call this every
# tick without ever paying for a model turn when there is nothing to do.
# Companion is dream_gate.py's AFK check — that one costs a network round
# trip to AW, so it is only worth running once this gate says something moved.
set -eu

# The state folder moved to ~/.local/state/pronis/senses: the new path when it exists (a link
# counts), else the old one when it exists, else the new one; the rule of senses/state.py.
state_path() {
  new="$HOME/.local/state/pronis/senses/$1"
  old="$HOME/.local/state/hai-senses/$1"
  if [ ! -e "$new" ] && [ ! -L "$new" ] && { [ -e "$old" ] || [ -L "$old" ]; }; then
    echo "$old"
  else
    echo "$new"
  fi
}

QUEUE_DB="${PRONIS_SENSES_QUEUE:-$(state_path queue.db)}"
MARKER="${PRONIS_DREAM_GATE_MARKER:-$(state_path dream_gate.marker)}"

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
