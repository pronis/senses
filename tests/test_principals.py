"""One token per caller: the door names the principal instead of asking a yes/no."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import TOKEN, event_body
from test_ingest import post, running

from pronis_senses.auth import GATEWAY, SENSES, principal
from pronis_senses.config import Config, ConfigError, read_tokens, token_for

SENSES_TOKEN = "senses-only-secret"


def store(tmp_path: Path, **principals: str) -> Path:
    token_dir = tmp_path / "tokens"
    token_dir.mkdir()
    for name, secret in principals.items():
        path = token_dir / name
        path.write_text(secret, encoding="utf-8")
        path.chmod(0o600)
    return token_dir


def test_one_file_per_principal_becomes_one_entry_per_principal(tmp_path):
    token_dir = store(tmp_path, gateway="g\n", senses="n")

    assert read_tokens(token_dir, tmp_path / "absent") == {"gateway": "g", "senses": "n"}


def test_an_already_installed_box_keeps_working_off_the_shared_file(tmp_path):
    legacy = tmp_path / "token"
    legacy.write_text("shared\n", encoding="utf-8")
    legacy.chmod(0o600)

    tokens = read_tokens(tmp_path / "tokens", legacy)

    assert tokens == {GATEWAY: "shared"}
    # The adapters present it under their own name and are still let in.
    assert token_for(tokens, SENSES) == "shared"


def test_after_migration_an_unminted_principal_is_an_error(tmp_path):
    tokens = read_tokens(store(tmp_path, gateway="g", senses="n"), tmp_path / "absent")

    assert token_for(tokens, SENSES) == "n"
    with pytest.raises(ConfigError):
        token_for(tokens, "surface")


def test_a_world_readable_principal_token_is_refused(tmp_path):
    """The 0600 rule the single file always carried, per principal."""
    token_dir = store(tmp_path, gateway="g")
    (token_dir / "gateway").chmod(0o644)

    with pytest.raises(ConfigError, match="readable by group or others"):
        read_tokens(token_dir, tmp_path / "absent")


def test_no_store_at_all_is_still_fatal(tmp_path):
    with pytest.raises(ConfigError):
        read_tokens(tmp_path / "tokens", tmp_path / "token")


def test_the_presented_token_names_its_principal():
    tokens = {GATEWAY: "g", SENSES: "n"}

    assert principal({"x-hai-token": "n"}, tokens) == SENSES
    assert principal({"authorization": "Bearer g"}, tokens) == GATEWAY
    assert principal({"x-hai-token": "nope"}, tokens) is None
    assert principal({"x-pronis-token": "n"}, tokens) == SENSES


def test_the_door_admits_every_known_principal_and_refuses_an_unknown_token(queue_path):
    config = Config(
        tokens={GATEWAY: TOKEN, SENSES: SENSES_TOKEN},
        host="127.0.0.1",
        port=0,
        queue_path=str(queue_path),
    )
    with running(config) as server:
        assert post(server, event_body(), token=SENSES_TOKEN)[0] == 202
        assert post(server, event_body(kind="other"), token=TOKEN)[0] == 202
        status, body = post(server, event_body(kind="third"), token="not-a-token")

    assert status == 401
    assert body == {"error": "local token required"}
