"""The `senses` channel: the C1 queue drained onto the OpenJarvis bus.

Registered in upstream's ``ChannelRegistry`` from here, so the engine gains a
sense channel with zero edits to its tree — E15 imports this module by name
from ``[plugins] modules`` and the decorator below does the rest.

Every event leaves the queue with the taint the door stamped on it (Spec 2
rule 1) in ``metadata["taint"]``. ``trust`` is left unresolved: ``sender`` on a
sense event is EXTERNAL content, so this bridge never turns it into a tier.
"""

from __future__ import annotations

import json
import logging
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

from hai_senses.change_gate import ChangeGate
from hai_senses.config import DEFAULT_QUEUE
from hai_senses.queue import QueuedEvent, SenseQueue
from hai_senses.triage import SenseEventType, TriageTable

CHANNEL_ID = "senses"
DEFAULT_DRAIN_LIMIT = 32
DEFAULT_POLL_S = 1.0
MAX_DELIVERY_ATTEMPTS = 3

log = logging.getLogger("hai_senses.channel")


@ChannelRegistry.register(CHANNEL_ID)
class SensesChannel(BaseChannel):
    """Read-only channel: the local senses queue, delivered at-least-once.

    Parameters
    ----------
    bus:
        The event bus to publish on. Anything with ``publish(event_type, data)``
        works, so tests drive a fake.
    queue_path:
        The C1 SQLite queue. Defaults to the door's.
    """

    channel_id = CHANNEL_ID

    def __init__(
        self,
        *,
        bus: Any | None = None,
        queue: SenseQueue | None = None,
        queue_path: str = DEFAULT_QUEUE,
    ) -> None:
        self._bus = bus
        self._queue = queue
        self._queue_path = queue_path
        self._owns_queue = queue is None
        self._handlers: list[ChannelHandler] = []
        self._status = ChannelStatus.DISCONNECTED
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # -- connection lifecycle -------------------------------------------------

    def connect(self, *, start_thread: bool = True, poll_s: float = DEFAULT_POLL_S) -> None:
        if self._status is ChannelStatus.CONNECTED:
            return
        if self._queue is None:
            self._queue = SenseQueue(self._queue_path)
        self._status = ChannelStatus.CONNECTED
        if start_thread:
            # Upstream drives a channel by holding it connected and expecting
            # it to push messages through its handlers on its own, the way
            # its telegram/discord channels run their own loop. Without this
            # thread the bridge would sit connected while the queue only grew.
            self._stop.clear()
            self._thread = threading.Thread(
                target=self.drain_forever, args=(poll_s,), daemon=True, name="senses-drain"
            )
            self._thread.start()

    def disconnect(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        if self._queue is not None and self._owns_queue:
            self._queue.close()
            self._queue = None
        self._status = ChannelStatus.DISCONNECTED

    def status(self) -> ChannelStatus:
        return self._status

    def list_channels(self) -> list[str]:
        return [CHANNEL_ID]

    def on_message(self, handler: ChannelHandler) -> None:
        self._handlers.append(handler)

    def send(
        self,
        channel: str,
        content: str,
        *,
        conversation_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Senses only ever report. Nothing is sent back down them."""
        log.warning("send() on the senses channel is not a route out; dropping")
        return False

    # -- the drain ------------------------------------------------------------

    def drain(self, limit: int = DEFAULT_DRAIN_LIMIT) -> list[ChannelMessage]:
        """Lease a batch, deliver it, ack what succeeded. Returns what was delivered.

        A message is acked only once every handler has seen it without
        raising, so a crash mid-batch or a handler that throws replays rather
        than loses (queue at-least-once). A handler that throws on every
        attempt would otherwise retry forever, so after
        ``MAX_DELIVERY_ATTEMPTS`` failed deliveries the message is acked
        anyway and the drop is logged, naming the id.
        """
        if self._queue is None:
            raise RuntimeError("connect() the senses channel before draining it")
        delivered: list[ChannelMessage] = []
        acked: list[int] = []
        failed: list[int] = []
        for queued in self._queue.lease(limit=limit):
            message = to_message(queued)
            if self._deliver(message):
                acked.append(queued.id)
            else:
                failed.append(queued.id)
            delivered.append(message)
        if failed:
            attempts = self._queue.fail(failed)
            for event_id in failed:
                if attempts.get(event_id, 0) >= MAX_DELIVERY_ATTEMPTS:
                    log.error(
                        "senses event %s dropped after %d failed deliveries",
                        event_id,
                        MAX_DELIVERY_ATTEMPTS,
                    )
                    acked.append(event_id)
        self._queue.ack(acked)
        return delivered

    def drain_forever(self, poll_s: float = DEFAULT_POLL_S) -> None:
        while not self._stop.is_set():
            try:
                drained = self.drain()
            except Exception:  # noqa: BLE001 -- one bad drain must not kill the loop
                log.exception("senses drain loop error")
                drained = []
            if not drained:
                self._stop.wait(poll_s)

    def _deliver(self, message: ChannelMessage) -> bool:
        """Run every handler; publish regardless. False if any handler raised."""
        ok = True
        for handler in self._handlers:
            try:
                handler(message)
            except Exception:  # noqa: BLE001 -- one bad handler must not stall the queue
                log.exception("senses handler error")
                ok = False
        if self._bus is not None:
            self._bus.publish(EventType.CHANNEL_MESSAGE_RECEIVED, message_event(message))
        return ok


def to_message(queued: QueuedEvent) -> ChannelMessage:
    """A queued sense event as a channel message, taint carried in metadata."""
    event = queued.event
    return ChannelMessage(
        channel=CHANNEL_ID,
        sender=event.sender or event.source,
        content=json.dumps(event.payload, sort_keys=True, default=str),
        message_id=str(queued.id),
        conversation_id=f"{event.source}/{event.kind}",
        metadata={
            "taint": event.taint,
            "source": event.source,
            "kind": event.kind,
            "urgency": event.urgency,
            "received_at": queued.received_at,
        },
    )


def message_event(message: ChannelMessage) -> dict[str, Any]:
    return {
        "channel": message.channel,
        "sender": message.sender,
        "content": message.content,
        "message_id": message.message_id,
        "conversation_id": message.conversation_id,
        "metadata": dict(message.metadata),
    }


def attach_triage(
    bus: Any, table: TriageTable | None = None, gate: ChangeGate | None = None
) -> Any:
    """Subscribe the triage scorer to the bus; returns the subscriber callback.

    It reads only senses traffic, and answers every event with one
    ``SENSE_TRIAGE_DECIDED`` carrying the band, the score and the sentence.

    A ``ChangeGate`` sits in front of the score table: a no-change tick from
    a source with a configured policy is answered in plain code and never
    reaches ``table.decide`` at all, so nothing downstream of triage wakes
    for it. A rate spike is never suppressed by the gate — it still reaches
    triage, carrying ``spike: true`` instead.
    """
    table = TriageTable() if table is None else table
    gate = ChangeGate() if gate is None else gate

    def on_message(event: Any) -> None:
        data = event.data
        if data.get("channel") != CHANNEL_ID:
            return
        metadata = data.get("metadata") or {}
        source = str(metadata.get("source", ""))
        kind = str(metadata.get("kind", ""))
        gated = gate.evaluate(source, kind, _content_payload(data))
        if not gated.forward:
            log.debug("change gate suppressed %s/%s: %s", source, kind, gated.reason)
            return
        decision = table.decide(
            source=source,
            kind=kind,
            score=float(metadata.get("urgency", 0.0)),
        )
        bus.publish(
            SenseEventType.SENSE_TRIAGE_DECIDED,
            {
                "channel": CHANNEL_ID,
                "message_id": data.get("message_id", ""),
                "source": metadata.get("source", ""),
                "kind": metadata.get("kind", ""),
                # Carried, never re-derived: a triage decision about EXTERNAL
                # content is itself about EXTERNAL content.
                "taint": metadata.get("taint", ""),
                "action": decision.action,
                "score": decision.score,
                "threshold": decision.threshold,
                "reason": decision.reason,
                "spike": gated.spike,
            },
        )

    bus.subscribe(EventType.CHANNEL_MESSAGE_RECEIVED, on_message)
    return on_message


def _content_payload(data: dict[str, Any]) -> dict[str, Any]:
    try:
        parsed = json.loads(data.get("content") or "{}")
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


__all__ = ["CHANNEL_ID", "SensesChannel", "attach_triage", "message_event", "to_message"]
