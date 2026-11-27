"""The real Matrix channel: registration, inbound sync, outbound send.

Everything here runs against a real ``nio.AsyncClient`` with its HTTP layer
served by a loopback aiohttp.web fake — no real homeserver, no real credentials, matching
Spec 2's "never against a live service" testing rule for this repo.
"""

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from matrix.channel import CHANNEL_ID, MatrixNioChannel, message_event

HOMESERVER = "https://matrix.example.org"
BOT = "@bot:example.org"
TOKEN = "shared-matrix-token"


class FakeEvent:
    def __init__(self, event_type, data):
        self.event_type = event_type
        self.data = data


class FakeBus:
    """Stands in for openjarvis' EventBus: same publish/subscribe surface."""

    def __init__(self):
        self.published: list[FakeEvent] = []

    def subscribe(self, event_type, callback):
        raise NotImplementedError("unused by these tests")

    def publish(self, event_type, data=None):
        self.published.append(FakeEvent(event_type, data or {}))

    def of(self, event_type):
        return [e.data for e in self.published if e.event_type is event_type]


@pytest.fixture
def bus():
    return FakeBus()


def make_channel(**over):
    kw = dict(homeserver=HOMESERVER, user_id=BOT, access_token=TOKEN)
    kw.update(over)
    return MatrixNioChannel(**kw)


def build_client(channel):
    """A real ``nio.AsyncClient``, logged in without a network call
    (``restore_login`` only sets local state), wired to the channel's own
    inbound callback exactly as ``_serve`` wires it in production.
    """
    import nio

    client = nio.AsyncClient(channel._homeserver, channel._user_id)
    client.restore_login(
        user_id=channel._user_id, device_id=channel._device_id, access_token=channel._access_token
    )
    channel._register(client)
    channel._client = client
    return client


def sync_body(events):
    return {
        "next_batch": "s1",
        "rooms": {
            "join": {
                "!room:example.org": {
                    "timeline": {"events": events},
                    "state": {"events": []},
                }
            }
        },
    }


def room_message_event(event_id="$1", sender="@sam:example.org", body="hi"):
    return {
        "type": "m.room.message",
        "event_id": event_id,
        "sender": sender,
        "origin_server_ts": 1,
        "content": {"msgtype": "m.text", "body": body},
    }


def received(bus):
    from openjarvis.core.events import EventType

    return bus.of(EventType.CHANNEL_MESSAGE_RECEIVED)


@asynccontextmanager
async def fake_homeserver(client, *, sync=None, send=(200, {"event_id": "$2"})):
    """Loopback Matrix homeserver answering /sync and /send; points ``client`` at it."""

    async def on_sync(request):
        return web.json_response(sync)

    async def on_send(request):
        status, payload = send
        return web.json_response(payload, status=status)

    app = web.Application()
    app.router.add_get("/_matrix/client/{v}/sync", on_sync)
    app.router.add_put("/_matrix/client/{v}/rooms/{room}/send/{etype}/{txn}", on_send)
    async with TestServer(app, host="127.0.0.1") as server:
        client.homeserver = str(server.make_url("")).rstrip("/")
        yield


def sync_once(client, events):
    async def run():
        async with fake_homeserver(client, sync=sync_body(events)):
            await client.sync(timeout=0, since=None)
        await client.close()

    asyncio.run(run())


# -- registration --------------------------------------------------------------


def test_importing_the_plugin_module_registers_under_a_distinct_key():
    from openjarvis.core.registry import ChannelRegistry
    from openjarvis.system.plugins import load_plugins

    assert load_plugins(["matrix.plugin"]) == []
    assert ChannelRegistry.contains(CHANNEL_ID)
    assert ChannelRegistry.get(CHANNEL_ID) is MatrixNioChannel
    # Upstream's own send-only "matrix" stub is a separate entry, untouched.
    from openjarvis.channels.matrix_channel import MatrixChannel

    assert ChannelRegistry.contains("matrix")
    assert ChannelRegistry.get("matrix") is MatrixChannel


def test_the_registry_can_build_the_channel_by_key():
    from openjarvis.core.registry import ChannelRegistry

    built = ChannelRegistry.create(
        CHANNEL_ID, homeserver=HOMESERVER, user_id=BOT, access_token=TOKEN
    )
    assert isinstance(built, MatrixNioChannel)


# -- connection lifecycle -------------------------------------------------------


def test_connect_without_credentials_is_an_error_status():
    ch = MatrixNioChannel()
    ch.connect()
    assert ch.status().value == "error"


def test_disconnect_before_connect_is_a_safe_noop():
    ch = make_channel()
    ch.disconnect()
    assert ch.status().value == "disconnected"


def test_send_without_a_running_loop_returns_false():
    assert make_channel().send("!room:example.org", "hi") is False


# -- inbound ---------------------------------------------------------------------


def test_inbound_room_message_reaches_the_bus_tainted_external(bus):
    ch = make_channel(bus=bus)
    client = build_client(ch)
    sync_once(client, [room_message_event()])

    [data] = received(bus)
    assert data["sender"] == "@sam:example.org"
    assert data["content"] == "hi"
    assert data["conversation_id"] == "!room:example.org"
    assert data["metadata"]["taint"] == "EXTERNAL"


def test_sender_is_mapped_through_channel_identity(bus):
    identity = SimpleNamespace(enabled=True, owner=["@sam:example.org"], trusted=[])
    config = SimpleNamespace(channel=SimpleNamespace(identity=identity))
    ch = make_channel(bus=bus, config=config)
    client = build_client(ch)
    sync_once(client, [room_message_event(sender="@sam:example.org")])

    data = received(bus)[0]
    assert data["trust"] == "owner"
    assert data["metadata"]["trust"] == "owner"


def test_sender_trust_is_unresolved_without_identity_config(bus):
    ch = make_channel(bus=bus)
    client = build_client(ch)
    sync_once(client, [room_message_event()])

    data = received(bus)[0]
    assert data["trust"] == ""
    assert "trust" not in data["metadata"]


def test_a_stranger_is_never_promoted_to_a_trust_tier(bus):
    identity = SimpleNamespace(enabled=True, owner=["@sam:example.org"], trusted=[])
    config = SimpleNamespace(channel=SimpleNamespace(identity=identity))
    ch = make_channel(bus=bus, config=config)
    client = build_client(ch)
    sync_once(client, [room_message_event(sender="@stranger:example.org")])

    assert received(bus)[0]["trust"] == "unknown"


def test_handlers_registered_on_the_channel_see_the_message(bus):
    ch = make_channel(bus=bus)
    client = build_client(ch)
    seen = []
    ch.on_message(seen.append)
    sync_once(client, [room_message_event()])

    assert [m.channel for m in seen] == [CHANNEL_ID]


def test_a_broken_handler_does_not_stall_delivery(bus):
    ch = make_channel(bus=bus)
    client = build_client(ch)

    def explode(_message):
        raise RuntimeError("handler is broken")

    ch.on_message(explode)
    sync_once(client, [room_message_event()])

    assert len(received(bus)) == 1


# -- outbound: the channel_send sink --------------------------------------------


def test_outbound_send_puts_the_message_and_publishes_sent(bus):
    from openjarvis.core.events import EventType

    ch = make_channel(bus=bus)
    client = build_client(ch)

    async def run():
        async with fake_homeserver(client):
            ok = await ch._send_async(client, "!room:example.org", "out")
        await client.close()
        return ok

    assert asyncio.run(run()) is True
    assert bus.of(EventType.CHANNEL_MESSAGE_SENT) == [
        {"channel": CHANNEL_ID, "content": "out", "conversation_id": "!room:example.org"}
    ]


def test_outbound_send_failure_does_not_publish(bus):
    from openjarvis.core.events import EventType

    ch = make_channel(bus=bus)
    client = build_client(ch)

    async def run():
        async with fake_homeserver(client, send=(403, {"errcode": "M_FORBIDDEN", "error": "no"})):
            ok = await ch._send_async(client, "!room:example.org", "out")
        await client.close()
        return ok

    assert asyncio.run(run()) is False
    assert bus.of(EventType.CHANNEL_MESSAGE_SENT) == []


# -- message_event() serialization -----------------------------------------------


def test_message_event_serializes_the_channel_message():
    from openjarvis.channels._stubs import ChannelMessage

    msg = ChannelMessage(
        channel=CHANNEL_ID,
        sender="@sam:example.org",
        content="hi",
        message_id="$1",
        conversation_id="!room:example.org",
        trust="owner",
        metadata={"taint": "EXTERNAL"},
    )
    assert message_event(msg) == {
        "channel": CHANNEL_ID,
        "sender": "@sam:example.org",
        "content": "hi",
        "message_id": "$1",
        "conversation_id": "!room:example.org",
        "trust": "owner",
        "metadata": {"taint": "EXTERNAL"},
    }
