"""`PRONIS_X` read beside `HAI_X`, from the mapping a caller passes (rename plan F2/R3b).

The engine's `openjarvis.core.pronis.env` reads only `os.environ`; these readers take an
`env` mapping so tests and callers can inject one. Same order: new name, old name, default.
"""

from __future__ import annotations

from collections.abc import Mapping


def env_value(env: Mapping[str, str], name: str, default=None):
    """`PRONIS_X` if set (even empty), else `HAI_X`, else `default`; either spelling in `name`."""
    base = name.removeprefix("PRONIS_").removeprefix("HAI_")
    return env.get("PRONIS_" + base, env.get("HAI_" + base, default))
