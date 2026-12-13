"""Where the sidecar keeps its state, picked at each use (never at import).

The folder moved from `~/.local/state/hai-senses` to `~/.local/state/pronis/senses`. A box
that pulled the code but has not run setup still holds its queue under the old folder, so a
path is the new one when it exists (a link counts), else the old one when it exists, else the
new one. The same rule is in `adapters/dream_gate.sh`.
"""

from __future__ import annotations

import os
from pathlib import Path

NEW = "~/.local/state/pronis/senses"
OLD = "~/.local/state/hai-senses"


def state_path(name: str) -> Path:
    new = Path(NEW, name).expanduser()
    old = Path(OLD, name).expanduser()
    return old if not os.path.lexists(new) and os.path.lexists(old) else new
