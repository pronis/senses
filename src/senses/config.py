"""Runtime configuration: the environment, plus one secret file shared by every sidecar."""

from __future__ import annotations

import ipaddress
import os
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from senses import settings
from senses.auth import GATEWAY
from senses.state import state_path

DEFAULT_PORT = 18702
DEFAULT_TOKEN_FILE = "~/.config/pronis/token"
# One file per principal: `tokens/gateway`, `tokens/senses`, ... The single file above is
# the pre-migration shape and stays readable, so an already-installed box keeps working.
DEFAULT_TOKEN_DIR = "~/.config/pronis/tokens"
MAX_BODY_BYTES = 256 * 1024
ALLOW_LAN_ENV = "PRONIS_SENSES_ALLOW_LAN"
# Chat apps whose notification text never enters this box's memory (names as sent over D-Bus,
# matched case-insensitively). Not checked against a live capture of each app.
DEFAULT_MESSENGER_APPS = (
    "Signal", "WhatsApp", "whatsapp-for-linux", "ZapZap", "WasIstLos", "Telegram Desktop",
    "Telegram", "Element", "Cinny", "Slack", "Discord", "Beeper", "Fractal", "Nheko",
)  # fmt: skip


class ConfigError(RuntimeError):
    """The sidecar cannot start with the configuration it was given."""


@dataclass(frozen=True)
class Config:
    # principal name -> that caller's own secret. Authorization reads the name.
    tokens: Mapping[str, str]
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    queue_path: str = field(default_factory=lambda: str(state_path("queue.db")))
    messenger_apps: tuple[str, ...] = DEFAULT_MESSENGER_APPS
    health_path: str = field(default_factory=lambda: str(state_path("health.db")))
    settings_path: str = field(default_factory=lambda: str(settings.path()))
    #: The program that shows one notice (the composition's machine/notify.py, with its
    #: interpreter). Empty: alerts are only in the panel.
    notify: tuple[str, ...] = ()
    #: Modules of other packages that bring checks of their own (the enabled addons').
    checks: tuple[str, ...] = ()

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Config:
        env = os.environ if env is None else env
        token_file = Path(env.get("PRONIS_TOKEN_FILE", DEFAULT_TOKEN_FILE)).expanduser()
        token_dir = Path(env.get("PRONIS_TOKEN_DIR", DEFAULT_TOKEN_DIR)).expanduser()
        return cls(
            tokens=read_tokens(token_dir, token_file),
            host=_validate_host(env.get("PRONIS_SENSES_HOST", "127.0.0.1"), env),
            port=int(env.get("PRONIS_SENSES_PORT", DEFAULT_PORT)),
            queue_path=env.get("PRONIS_SENSES_QUEUE") or str(state_path("queue.db")),
            messenger_apps=_split_apps(env.get("PRONIS_SENSES_MESSENGER_APPS")),
            health_path=env.get("PRONIS_SENSES_HEALTH") or str(state_path("health.db")),
            settings_path=str(settings.path(env)),
            notify=tuple(shlex.split(env.get("PRONIS_SENSES_NOTIFY") or "")),
            checks=tuple((env.get("PRONIS_SENSES_CHECKS") or "").split()),
        )


def _split_apps(raw: str | None) -> tuple[str, ...]:
    if raw is None:
        return DEFAULT_MESSENGER_APPS
    return tuple(name.strip() for name in raw.split(",") if name.strip())


def _validate_host(host: str, env: dict[str, str]) -> str:
    """Spec 2 rule 5: the door binds loopback only, unless the owner opts into LAN."""
    if env.get(ALLOW_LAN_ENV) == "1":
        return host
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        raise ConfigError(
            f"PRONIS_SENSES_HOST {host!r} is not loopback; "
            f"set {ALLOW_LAN_ENV}=1 to bind beyond localhost"
        )
    return host


def read_tokens(token_dir: Path, legacy_file: Path) -> dict[str, str]:
    """The token store: principal name -> that principal's own secret.

    `token_dir` holds one file per principal, named after it. A box that has not re-run
    `install.sh` has no such directory, only the pre-migration shared file — that secret
    is loaded as `gateway`, the authority every holder of that file already has today.
    """
    tokens: dict[str, str] = {}
    if token_dir.is_dir():
        for path in sorted(token_dir.iterdir()):
            if not path.is_file():
                continue
            # Same 0600 rule the single file has always carried: a per-principal token is
            # the same secret in a smaller blast radius, not a weaker one.
            secret = read_token(path)
            if secret:
                tokens[path.name] = secret
    if tokens:
        return tokens
    return {GATEWAY: read_token(legacy_file)}


def token_for(tokens: Mapping[str, str], principal: str) -> str:
    """The secret this caller presents. Before migration the store holds only the one
    shared secret, and every caller presents it — exactly today's behaviour."""
    if principal in tokens:
        return tokens[principal]
    if set(tokens) == {GATEWAY}:
        return tokens[GATEWAY]
    raise ConfigError(f"no token for principal {principal!r} in the token store")


def read_token(path: Path) -> str:
    """Spec 2 rule 5: one shared local secret, in one file, never in a flag or an env var."""
    try:
        mode = path.stat().st_mode
        token = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"shared local token unreadable at {path}: {exc}") from exc
    if mode & 0o077:
        raise ConfigError(
            f"shared local token file {path} is readable by group or others; run: chmod 600 {path}"
        )
    if not token:
        raise ConfigError(f"shared local token file {path} is empty")
    return token
