"""Runtime configuration: the environment, plus one secret file shared by every sidecar."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PORT = 18702
DEFAULT_TOKEN_FILE = "~/.config/hai/token"
DEFAULT_QUEUE = "~/.local/state/hai-senses/queue.db"
MAX_BODY_BYTES = 256 * 1024


class ConfigError(RuntimeError):
    """The sidecar cannot start with the configuration it was given."""


@dataclass(frozen=True)
class Config:
    token: str
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    queue_path: str = DEFAULT_QUEUE

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Config:
        env = os.environ if env is None else env
        token_file = Path(env.get("HAI_TOKEN_FILE", DEFAULT_TOKEN_FILE)).expanduser()
        return cls(
            token=read_token(token_file),
            host=env.get("HAI_SENSES_HOST", "127.0.0.1"),
            port=int(env.get("HAI_SENSES_PORT", DEFAULT_PORT)),
            queue_path=env.get("HAI_SENSES_QUEUE", DEFAULT_QUEUE),
        )


def read_token(path: Path) -> str:
    """Spec 2 rule 5: one shared local secret, in one file, never in a flag or an env var."""
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"shared local token unreadable at {path}: {exc}") from exc
    if not token:
        raise ConfigError(f"shared local token file {path} is empty")
    return token
