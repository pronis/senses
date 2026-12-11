"""The readers take `PRONIS_X` only (rename plan F7b)."""

from senses.config import Config


def test_config_reads_only_the_new_names(tmp_path):
    token = tmp_path / "token"
    token.write_text("t" * 32)
    token.chmod(0o600)
    config = Config.from_env({
        "PRONIS_TOKEN_FILE": str(token),
        "PRONIS_TOKEN_DIR": str(tmp_path / "nodir"),
        "PRONIS_SENSES_PORT": "1234",
        "PRONIS_SENSES_QUEUE": "q.db",
        "PRONIS_SENSES_HOST": "0.0.0.0",
        "PRONIS_SENSES_ALLOW_LAN": "1",
    })
    assert (config.port, config.queue_path, config.host) == (1234, "q.db", "0.0.0.0")
