"""``MatrixNioChannel`` — a real Matrix Client-Server API channel on matrix-nio.

Registered in upstream's ``ChannelRegistry`` from here, so the engine gains a
Matrix channel with zero edits to its tree — same pattern C5
(``pronis_senses.channel.SensesChannel``) already uses for the ``senses``
channel: a plain ``@ChannelRegistry.register`` decorator, imported by name
from ``[plugins] modules``.

Registered as ``"matrix-nio"``, not ``"matrix"``: importing ``openjarvis.channels``
(which every channel module, including this one, ends up importing transitively
through ``openjarvis.core.registry``) already auto-imports upstream's own
``channels.matrix_channel``, which claims the ``"matrix"`` key for a send-only
httpx stub with no sync loop and no inbound messages. ``ChannelRegistry.register``
raises ``ValueError`` on a duplicate key, and upstream's import loop only catches
``ImportError`` — so registering under ``"matrix"`` a second time would crash
*importing* ``openjarvis.channels`` altogether, for every channel, not just this
one. A distinct key is the zero-upstream-edit way to coexist with that stub.

Every inbound Matrix event is EXTERNAL content (a stranger's or even the
owner's own client sent it over a network the process does not control), so
it is stamped the same way the senses door stamps everything (Spec 2 rule 1)
and never read off the event. The sender's Matrix user id is mapped to a
trust tier through upstream's own ``[channel.identity]`` mechanism
(``openjarvis.security.trust``) rather than a second, sidecar-local copy of
that logic.

Outbound ``send()`` is the engine's ``channel_send`` sink
(``openjarvis.security.taint.EXTERNAL_SINKS``): EXTERNAL content driving it
needs an approval on top of the usual checks. That enforcement lives at the
tool-dispatch layer and is E1's job, not this channel's — same as upstream's
own ``matrix`` stub, ``send()`` here does the wire send unconditionally once
it is actually called.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
from typing import Any

from openjarvis.channels._stubs import (
    BaseChannel,
    ChannelHandler,
    ChannelMessage,
    ChannelStatus,
)
from openjarvis.core.events import EventType
from openjarvis.core.registry import ChannelRegistry
from openjarvis.security.trust import TRUST_KEY, identity_config, resolve_trust

CHANNEL_ID = "matrix-nio"
TAINT = "EXTERNAL"  # Every Matrix event is external content; never read off the event.
DEFAULT_DEVICE_ID = "hai-senses-matrix"
DEFAULT_SEND_TIMEOUT_S = 10.0
DEFAULT_START_TIMEOUT_S = 10.0
DEFAULT_SYNC_TIMEOUT_MS = 30_000

log = logging.getLogger("hai_senses.matrix.channel")


@ChannelRegistry.register(CHANNEL_ID)
class MatrixNioChannel(BaseChannel):
    """A logged-in Matrix client: sync loop in, ``room_send`` out.

    Parameters
    ----------
    homeserver, user_id, access_token, device_id:
        Login material for ``AsyncClient.restore_login`` — no password flow,
        so no interactive login ever happens here (that is the owner's step,
        see ``hai-texting/docs/compose.yaml``). Each falls back to a ``MATRIX_*`` env var.
    bus:
        The event bus to publish on. Anything with ``publish(event_type, data)``
        works, so tests drive a fake.
    config:
        The engine's ``Config`` (for ``config.channel.identity``), used to
        resolve a sender's trust tier. ``None`` leaves every sender unresolved,
        same as upstream's ``identity_config`` does when the feature is off.
    """

    channel_id = CHANNEL_ID

    def __init__(
        self,
        *,
        homeserver: str = "",
        user_id: str = "",
        access_token: str = "",
        device_id: str = "",
        bus: Any | None = None,
        config: Any | None = None,
        sync_timeout_ms: int = DEFAULT_SYNC_TIMEOUT_MS,
        send_timeout_s: float = DEFAULT_SEND_TIMEOUT_S,
        start_timeout_s: float = DEFAULT_START_TIMEOUT_S,
    ) -> None:
        self._homeserver = homeserver or os.environ.get("MATRIX_HOMESERVER", "")
        self._user_id = user_id or os.environ.get("MATRIX_USER_ID", "")
        self._access_token = access_token or os.environ.get("MATRIX_ACCESS_TOKEN", "")
        self._device_id = device_id or os.environ.get("MATRIX_DEVICE_ID", DEFAULT_DEVICE_ID)
        self._bus = bus
        self._config = config
        self._sync_timeout_ms = sync_timeout_ms
        self._send_timeout_s = send_timeout_s
        self._start_timeout_s = start_timeout_s
        self._handlers: list[ChannelHandler] = []
        self._status = ChannelStatus.DISCONNECTED
        self._client: Any | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._lifecycle_lock = threading.RLock()

    # -- connection lifecycle -------------------------------------------------

    def connect(self) -> None:
        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                log.warning("matrix-nio channel already connected; ignoring")
                return
            if not (self._homeserver and self._user_id and self._access_token):
                log.warning("matrix-nio channel missing homeserver/user_id/access_token")
                self._status = ChannelStatus.ERROR
                return
            self._ready.clear()
            self._status = ChannelStatus.CONNECTING
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
            if not self._ready.wait(timeout=self._start_timeout_s):
                self._status = ChannelStatus.ERROR
                log.warning("matrix-nio sync loop did not start within %ss", self._start_timeout_s)

    def disconnect(self) -> None:
        with self._lifecycle_lock:
            loop, stop_event = self._loop, self._stop_event
            if loop is not None and stop_event is not None:
                try:
                    loop.call_soon_threadsafe(stop_event.set)
                except RuntimeError:
                    pass  # loop already stopped
            if self._thread is not None:
                self._thread.join(timeout=self._start_timeout_s)
            self._thread = None
            self._status = ChannelStatus.DISCONNECTED

    def status(self) -> ChannelStatus:
        return self._status

    def list_channels(self) -> list[str]:
        return [CHANNEL_ID]

    def on_message(self, handler: ChannelHandler) -> None:
        self._handlers.append(handler)

    # -- the sync loop (runs on its own thread + event loop) ------------------

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._stop_event = asyncio.Event()
        try:
            loop.run_until_complete(self._serve())
        finally:
            asyncio.set_event_loop(None)
            loop.close()
            self._loop = None
            self._stop_event = None

    async def _serve(self) -> None:
        import nio

        client = nio.AsyncClient(self._homeserver, self._user_id)
        client.restore_login(
            user_id=self._user_id, device_id=self._device_id, access_token=self._access_token
        )
        self._register(client)
        self._client = client
        self._status = ChannelStatus.CONNECTED
        self._ready.set()
        stop_event = self._stop_event
        assert stop_event is not None
        sync_task = asyncio.ensure_future(client.sync_forever(timeout=self._sync_timeout_ms))
        stop_task = asyncio.ensure_future(stop_event.wait())
        try:
            await asyncio.wait({sync_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (sync_task, stop_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(sync_task, stop_task, return_exceptions=True)
            await client.close()
            self._client = None

    def _register(self, client: Any) -> None:
        """Wire the inbound callback onto *client*. Split out so tests can drive
        a client directly, without the background thread or a real sync loop.
        """
        import nio

        client.add_event_callback(self._on_room_message, nio.RoomMessageText)

    async def _on_room_message(self, room: Any, event: Any) -> None:
        self._deliver(self._to_channel_message(room, event))

    def _to_channel_message(self, room: Any, event: Any) -> ChannelMessage:
        metadata: dict[str, Any] = {
            "taint": TAINT,
            "room_id": room.room_id,
            "event_id": event.event_id,
        }
        identity = identity_config(self._config)
        trust = ""
        if identity is not None:
            trust = resolve_trust(identity, CHANNEL_ID, event.sender).value
            metadata[TRUST_KEY] = trust
        return ChannelMessage(
            channel=CHANNEL_ID,
            sender=event.sender,
            content=event.body,
            message_id=event.event_id,
            conversation_id=room.room_id,
            trust=trust,
            metadata=metadata,
        )

    def _deliver(self, message: ChannelMessage) -> None:
        for handler in self._handlers:
            try:
                handler(message)
            except Exception:  # noqa: BLE001 -- one bad handler must not stall the sync loop
                log.exception("matrix-nio handler error")
        if self._bus is not None:
            self._bus.publish(EventType.CHANNEL_MESSAGE_RECEIVED, message_event(message))

    # -- outbound ---------------------------------------------------------------

    def send(
        self,
        channel: str,
        content: str,
        *,
        conversation_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Send *content* into Matrix room *channel* (a room id, per the
        ``BaseChannel`` contract — the destination, not a type label).
        """
        loop, client = self._loop, self._client
        if loop is None or client is None:
            log.warning("send() on a disconnected matrix-nio channel")
            return False
        future = asyncio.run_coroutine_threadsafe(self._send_async(client, channel, content), loop)
        try:
            return future.result(timeout=self._send_timeout_s)
        except Exception:
            log.exception("matrix-nio send failed")
            return False

    async def _send_async(self, client: Any, room_id: str, content: str) -> bool:
        import nio

        response = await client.room_send(
            room_id=room_id,
            message_type="m.room.message",
            content={"msgtype": "m.text", "body": content},
        )
        ok = isinstance(response, nio.RoomSendResponse)
        if ok and self._bus is not None:
            self._bus.publish(
                EventType.CHANNEL_MESSAGE_SENT,
                {"channel": CHANNEL_ID, "content": content, "conversation_id": room_id},
            )
        return ok


def message_event(message: ChannelMessage) -> dict[str, Any]:
    return {
        "channel": message.channel,
        "sender": message.sender,
        "content": message.content,
        "message_id": message.message_id,
        "conversation_id": message.conversation_id,
        "trust": message.trust,
        "metadata": dict(message.metadata),
    }


__all__ = ["CHANNEL_ID", "MatrixNioChannel", "message_event"]
