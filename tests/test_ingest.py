"""The door on :18702: authenticated, tainting, queueing, and durable across a restart."""

import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager

import pytest
from conftest import TOKEN, event_body

from senses.config import Config, ConfigError, read_token
from senses.ingest import ENDPOINT, IngestServer
from senses.queue import SenseQueue


@contextmanager
def running(config: Config):
    queue = SenseQueue(config.queue_path)
    server = IngestServer(config, queue)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
        queue.close()


def post(server, body, token=TOKEN, path=ENDPOINT):
    headers = {"content-type": "application/json"}
    if token is not None:
        headers["x-pronis-token"] = token
    request = urllib.request.Request(
        server.url + path, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def test_an_accepted_event_is_queued_tainted(config):
    with running(config) as server:
        status, body = post(server, event_body())
        assert status == 202
        assert body["deduped"] is False
        assert body["taint"] == "EXTERNAL"
        queued = server.queue.lease()
        assert len(queued) == 1
        assert queued[0].event.taint == "EXTERNAL"
        assert queued[0].event.sender == "sam"


def test_an_adapter_claiming_a_weaker_taint_is_still_stamped_external(config):
    with running(config) as server:
        status, body = post(server, event_body(taint="TRUSTED", source="watchdog"))
        assert (status, body["taint"]) == (202, "EXTERNAL")
        assert server.queue.lease()[0].event.taint == "EXTERNAL"


@pytest.mark.parametrize("token", [None, "", "wrong-token", "shared-local-toke"])
def test_an_unauthenticated_post_is_refused_and_queues_nothing(config, token):
    with running(config) as server:
        status, body = post(server, event_body(), token=token)
        assert status == 401
        assert "token" in body["error"]
        assert server.queue.pending() == 0


def test_a_bearer_token_is_accepted(config):
    with running(config) as server:
        request = urllib.request.Request(
            server.url + ENDPOINT,
            data=json.dumps(event_body()).encode(),
            headers={"Authorization": f"Bearer {TOKEN}"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            assert response.status == 202


def test_health_needs_the_token_too(config):
    with running(config) as server:
        request = urllib.request.Request(server.url + "/healthz", method="GET")
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(request, timeout=5)
        assert exc.value.code == 401


@pytest.mark.parametrize(
    "body",
    [
        {"kind": "notification", "payload": {}, "urgency": 0.1},
        {"source": "dbus-notify", "payload": {}, "urgency": 0.1},
        {"source": "dbus-notify", "kind": "n", "payload": "text", "urgency": 0.1},
        {"source": "dbus-notify", "kind": "n", "payload": {}},
        {"source": "dbus-notify", "kind": "n", "payload": {}, "urgency": 1.5},
        {"source": "dbus-notify", "kind": "n", "payload": {}, "urgency": -0.1},
        {"source": "dbus-notify", "kind": "n", "payload": {}, "urgency": "high"},
        {"source": " ", "kind": "n", "payload": {}, "urgency": 0.1},
        {"source": "s", "kind": "n", "payload": {}, "urgency": 0.1, "sender": 7},
    ],
)
def test_a_malformed_event_is_refused(config, body):
    with running(config) as server:
        status, _ = post(server, body)
        assert status == 400
        assert server.queue.pending() == 0


def test_an_unknown_path_is_a_404(config):
    with running(config) as server:
        assert post(server, event_body(), path="/v1/senses/events")[0] == 404


def test_a_repeat_within_the_window_is_deduped_over_http(config):
    with running(config) as server:
        first = post(server, event_body())[1]
        second = post(server, event_body())[1]
        assert second == {"id": first["id"], "deduped": True, "taint": "EXTERNAL"}
        assert server.queue.pending() == 1


def test_events_survive_a_restart_of_the_door(config):
    with running(config) as server:
        post(server, event_body())
        post(server, event_body(kind="notification-closed"))

    with running(config) as server:
        queued = server.queue.lease()
        assert [q.event.kind for q in queued] == ["notification", "notification-closed"]
        assert all(q.event.taint == "EXTERNAL" for q in queued)


def test_the_token_file_is_the_only_source_of_the_secret(tmp_path):
    path = tmp_path / "token"
    with pytest.raises(ConfigError):
        read_token(path)
    path.write_text("  \n")
    path.chmod(0o600)
    with pytest.raises(ConfigError):
        read_token(path)
    path.write_text(f"{TOKEN}\n")
    assert read_token(path) == TOKEN


def test_a_group_or_other_readable_token_file_is_refused(tmp_path):
    path = tmp_path / "token"
    path.write_text(TOKEN)
    path.chmod(0o644)
    with pytest.raises(ConfigError):
        read_token(path)
    path.chmod(0o600)
    assert read_token(path) == TOKEN


def test_config_reads_port_18702_by_default(tmp_path):
    path = tmp_path / "token"
    path.write_text(TOKEN)
    path.chmod(0o600)
    # An absent token dir, or the box's own ~/.config/pronis/tokens adds every real caller.
    config = Config.from_env(
        {"PRONIS_TOKEN_FILE": str(path), "PRONIS_TOKEN_DIR": str(tmp_path / "none")}
    )
    assert (config.host, config.port, config.tokens) == ("127.0.0.1", 18702, {"gateway": TOKEN})


def test_a_non_loopback_host_is_refused(tmp_path):
    path = tmp_path / "token"
    path.write_text(TOKEN)
    path.chmod(0o600)
    with pytest.raises(ConfigError):
        Config.from_env({"PRONIS_TOKEN_FILE": str(path), "PRONIS_SENSES_HOST": "0.0.0.0"})


def test_a_non_loopback_host_is_accepted_with_allow_lan(tmp_path):
    path = tmp_path / "token"
    path.write_text(TOKEN)
    path.chmod(0o600)
    config = Config.from_env(
        {
            "PRONIS_TOKEN_FILE": str(path),
            "PRONIS_SENSES_HOST": "0.0.0.0",
            "PRONIS_SENSES_ALLOW_LAN": "1",
        }
    )
    assert config.host == "0.0.0.0"
