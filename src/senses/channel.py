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
import time
from dataclasses import replace
from typing import Any

from openjarvis.channels._stubs import (
    BaseChannel,
    ChannelHandler,
    ChannelMessage,
    ChannelStatus,
)
from openjarvis.core.events import EventType
from openjarvis.core.registry import ChannelRegistry

from pronis_senses.change_gate import ChangeGate
from pronis_senses.config import DEFAULT_QUEUE
from pronis_senses.queue import QueuedEvent, SenseQueue
from pronis_senses.triage import ESCALATE, REACT, SenseEventType, TriageDecision, TriageTable

CHANNEL_ID = "senses"
DEFAULT_DRAIN_LIMIT = 32
DEFAULT_POLL_S = 1.0
MAX_DELIVERY_ATTEMPTS = 3
PURGE_EVERY_S = 60.0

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
    table, gate:
        The triage table and change gate the channel scores with before it
        delivers. Default to the shipped ones.
    """

    channel_id = CHANNEL_ID

    def __init__(
        self,
        *,
        bus: Any | None = None,
        queue: SenseQueue | None = None,
        queue_path: str = DEFAULT_QUEUE,
        table: TriageTable | None = None,
        gate: ChangeGate | None = None,
    ) -> None:
        self._bus = bus
        self._table = TriageTable() if table is None else table
        self._gate = ChangeGate() if gate is None else gate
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
        last_purge = float("-inf")  # first pass purges: a restart clears what piled up
        while not self._stop.is_set():
            try:
                if time.monotonic() - last_purge >= PURGE_EVERY_S:
                    # Acked rows hold other people's message text and suppress nothing
                    # once the dedup window passes, so they are not kept past it.
                    self._queue.purge_acked()
                    last_purge = time.monotonic()
                drained = self.drain()
            except Exception:  # noqa: BLE001 -- one bad drain must not kill the loop
                log.exception("senses drain loop error")
                drained = []
            if not drained:
                self._stop.wait(poll_s)

    def _deliver(self, message: ChannelMessage) -> bool:
        """Publish, score, then wake the handlers only for what triage acts on.

        Every event reaches the bus unchanged — the cockpit's Senses surface
        reads the JSON content and the full metadata. Only a ``react`` or an
        ``escalate`` reaches the registered handlers, and it reaches them as a
        sentence rather than the raw payload, because upstream's bridge feeds a
        handler's message straight to the agent as a user turn. A drop, an
        acknowledge, or a tick the change gate answered is handled by triage
        itself: no handler runs and the event is still acked.
        """
        data = message_event(message)
        if self._bus is not None:
            self._bus.publish(EventType.CHANNEL_MESSAGE_RECEIVED, data)
        decision = _decide(self._table, self._gate, data, self._bus)
        if decision is None or decision.action not in (REACT, ESCALATE):
            return True
        for_agent = replace(message, content=agent_sentence(decision, _content_payload(data)))
        ok = True
        for handler in self._handlers:
            try:
                handler(for_agent)
            except Exception:  # noqa: BLE001 -- one bad handler must not stall the queue
                log.exception("senses handler error")
                ok = False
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
    """Subscribe the triage scorer to a bus this caller does not own.

    The plugin path no longer needs it: ``SensesChannel`` scores its own
    traffic in ``_deliver`` before it delivers, so attaching this to the same
    bus the channel publishes on answers every event twice. It stays for a
    caller watching a bus someone else fills with senses traffic.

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
        _decide(table, gate, data, bus)

    bus.subscribe(EventType.CHANNEL_MESSAGE_RECEIVED, on_message)
    return on_message


def _decide(
    table: TriageTable, gate: ChangeGate, data: dict[str, Any], bus: Any | None
) -> TriageDecision | None:
    """Score one senses message event, publishing the decision on the bus.

    ``None`` when the change gate answered the event: a no-change tick gets
    no decision, so nothing downstream of triage wakes for it.
    """
    metadata = data.get("metadata") or {}
    source = str(metadata.get("source", ""))
    kind = str(metadata.get("kind", ""))
    gated = gate.evaluate(source, kind, _content_payload(data))
    if not gated.forward:
        log.debug("change gate suppressed %s/%s: %s", source, kind, gated.reason)
        return None
    decision = table.decide(source=source, kind=kind, score=float(metadata.get("urgency", 0.0)))
    if bus is not None:
        bus.publish(
            SenseEventType.SENSE_TRIAGE_DECIDED,
            {
                "channel": CHANNEL_ID,
                "message_id": data.get("message_id", ""),
                "source": source,
                "kind": kind,
                # Carried, never re-derived: a triage decision about EXTERNAL
                # content is itself about EXTERNAL content.
                "taint": metadata.get("taint", ""),
                # The app's name only, so the Senses table can say which thing it
                # judged; the summary and body stay off the bus like all content.
                "subject": str(_content_payload(data).get("app") or ""),
                "action": decision.action,
                "score": decision.score,
                "threshold": decision.threshold,
                "reason": decision.reason,
                "spike": gated.spike,
            },
        )
    return decision


def agent_sentence(decision: TriageDecision, payload: dict[str, Any]) -> str:
    """What a handler is handed: the triage reason, then the payload in words.

    Never the JSON the bus carries — an agent handed ``{"mtime": 1757...}``
    as a user turn answers the string rather than the event.
    """
    details = ", ".join(f"{key}: {value}" for key, value in sorted(payload.items()))
    if not details:
        return decision.reason
    return f"{decision.reason} It reports {details}."


def _content_payload(data: dict[str, Any]) -> dict[str, Any]:
    try:
        parsed = json.loads(data.get("content") or "{}")
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


__all__ = [
    "CHANNEL_ID",
    "SensesChannel",
    "agent_sentence",
    "attach_triage",
    "message_event",
    "to_message",
]
