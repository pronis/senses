"""The `senses` channel: registration, the drain, taint carried, triage on the bus."""

import json
import time

import pytest
from conftest import event_body

from pronis_senses.channel import CHANNEL_ID, SensesChannel, attach_triage
from pronis_senses.event import SenseEvent
from pronis_senses.triage import (
    ACKNOWLEDGE,
    DEFAULT_PER_SOURCE,
    DEFAULT_THRESHOLDS,
    DROP,
    ESCALATE,
    REACT,
    SenseEventType,
    TriageTable,
)

# Never spelled as a literal: the bands are config, and a test that hardcodes
# one silently stops testing what the table says once the config moves.
ACTED_ON = DEFAULT_THRESHOLDS[ESCALATE]
WATCHDOG = DEFAULT_PER_SOURCE["watchdog"]


class FakeEvent:
    def __init__(self, event_type, data):
        self.event_type = event_type
        self.data = data


class FakeBus:
    """Stands in for openjarvis' EventBus: same publish/subscribe surface."""

    def __init__(self):
        self.published: list[FakeEvent] = []
        self._subscribers: dict[object, list] = {}

    def subscribe(self, event_type, callback):
        self._subscribers.setdefault(event_type, []).append(callback)

    def publish(self, event_type, data=None):
        event = FakeEvent(event_type, data or {})
        self.published.append(event)
        for callback in list(self._subscribers.get(event_type, [])):
            callback(event)
        return event

    def of(self, event_type):
        return [e.data for e in self.published if e.event_type is event_type]


@pytest.fixture
def bus():
    return FakeBus()


@pytest.fixture
def channel(bus, queue):
    # start_thread=False: these tests drive drain() by hand to assert on one
    # batch at a time, rather than racing a background thread doing the same.
    ch = SensesChannel(bus=bus, queue=queue)
    ch.connect(start_thread=False)
    yield ch
    ch.disconnect()


def wait_for(predicate, timeout=2.0, interval=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def push(queue, **over):
    return queue.append(SenseEvent.parse(event_body(**over)))[0]


def received(bus):
    from openjarvis.core.events import EventType

    return bus.of(EventType.CHANNEL_MESSAGE_RECEIVED)


def decisions(bus):
    return bus.of(SenseEventType.SENSE_TRIAGE_DECIDED)


# -- registration ------------------------------------------------------------


def test_importing_the_plugin_module_registers_the_channel_upstream():
    from openjarvis.core.registry import ChannelRegistry
    from openjarvis.system.plugins import load_plugins

    assert load_plugins(["pronis_senses.plugin"]) == []
    assert ChannelRegistry.contains(CHANNEL_ID)
    assert ChannelRegistry.get(CHANNEL_ID) is SensesChannel


def test_the_registry_can_build_the_channel_by_key(queue_path):
    from openjarvis.core.registry import ChannelRegistry

    built = ChannelRegistry.create(CHANNEL_ID, queue_path=str(queue_path))
    assert isinstance(built, SensesChannel)


# -- the drain ---------------------------------------------------------------


def test_the_drain_puts_every_queued_event_on_the_bus(channel, queue, bus):
    push(queue)
    push(queue, source="activitywatch", kind="afk", payload={"status": "afk"}, urgency=0.2)
    assert len(channel.drain()) == 2
    assert [d["conversation_id"] for d in received(bus)] == [
        "dbus-notify/notification",
        "activitywatch/afk",
    ]


def test_the_drain_carries_the_taint_the_door_stamped(channel, queue, bus):
    push(queue)
    channel.drain()
    assert received(bus)[0]["metadata"]["taint"] == "EXTERNAL"


def test_the_payload_rides_as_content_and_the_sense_shape_as_metadata(channel, queue, bus):
    push(queue)
    channel.drain()
    data = received(bus)[0]
    assert json.loads(data["content"]) == {"app": "Signal", "body": "hi"}
    assert data["metadata"]["source"] == "dbus-notify"
    assert data["metadata"]["kind"] == "notification"
    assert data["metadata"]["urgency"] == 0.4


def test_a_drained_event_is_acked_and_not_delivered_twice(channel, queue, bus):
    push(queue)
    channel.drain()
    assert channel.drain() == []
    assert queue.pending() == 0


def test_handlers_registered_on_the_channel_see_the_message(channel, queue):
    seen = []
    channel.on_message(seen.append)
    push(queue, urgency=ACTED_ON)
    channel.drain()
    assert [m.channel for m in seen] == [CHANNEL_ID]


def test_a_broken_handler_does_not_stall_the_queue(channel, queue, bus):
    """The loop moves on to the next event; it does not discard the failed one."""
    seen = []

    def flaky(message):
        seen.append(message.metadata["kind"])
        if message.metadata["kind"] == "notification":
            raise RuntimeError("handler is broken")

    channel.on_message(flaky)
    push(queue, urgency=ACTED_ON)
    push(queue, source="activitywatch", kind="afk", payload={"status": "afk"}, urgency=ACTED_ON)
    channel.drain()
    assert seen == ["notification", "afk"]
    assert len(received(bus)) == 2
    assert queue.pending() == 1  # the failing one stays; nothing was lost or skipped


def test_a_permanently_broken_handler_is_dropped_after_three_attempts(channel, queue, caplog):
    def explode(_message):
        raise RuntimeError("handler is broken")

    channel.on_message(explode)
    msg_id = push(queue, urgency=ACTED_ON)

    channel.drain()
    assert queue.pending() == 1

    channel.drain()
    assert queue.pending() == 1

    with caplog.at_level("ERROR", logger="hai_senses.channel"):
        channel.drain()

    assert queue.pending() == 0
    assert f"senses event {msg_id} dropped after 3 failed deliveries" in caplog.text


def test_sender_is_never_promoted_to_a_trust_tier(channel, queue):
    push(queue, sender="owner")
    assert channel.drain()[0].trust == ""


def test_the_channel_is_read_only(channel):
    assert channel.send(CHANNEL_ID, "hello") is False


def test_draining_before_connect_is_an_error(queue_path):
    with pytest.raises(RuntimeError):
        SensesChannel(queue_path=str(queue_path)).drain()


# -- the background drain thread ----------------------------------------------


def test_connect_starts_a_thread_that_drains_on_its_own(bus, queue_path):
    ch = SensesChannel(bus=bus, queue_path=str(queue_path))
    ch.connect(poll_s=0.01)
    try:
        push(ch._queue)
        assert wait_for(lambda: len(received(bus)) == 1)
    finally:
        ch.disconnect()


def test_the_drain_thread_purges_acked_rows_past_the_dedup_window(bus, queue, queue_path):
    now = time.time()
    old = now - 3600

    def add(text, at):
        return queue.append(SenseEvent.parse(event_body(payload={"body": text})), now=at)[0]

    stale_acked, fresh_acked, stale_unacked = add("a", old), add("b", now), add("c", old)
    queue.ack([stale_acked, fresh_acked])
    queue.lease(limit=1, lease_s=3600, now=now)  # park the unacked row so the drain leaves it be

    def ids():
        return sorted(r["id"] for r in queue._db.execute("SELECT id FROM events"))

    ch = SensesChannel(bus=bus, queue_path=str(queue_path))
    ch.connect(poll_s=0.01)
    try:
        assert wait_for(lambda: stale_acked not in ids())
        assert ids() == sorted([fresh_acked, stale_unacked])
    finally:
        ch.disconnect()


def test_disconnect_stops_the_thread_and_closes_the_queue(bus, queue_path):
    ch = SensesChannel(bus=bus, queue_path=str(queue_path))
    ch.connect(poll_s=0.01)
    thread = ch._thread
    assert thread.is_alive()
    ch.disconnect()
    assert thread.is_alive() is False
    with pytest.raises(RuntimeError):
        ch.drain()


def test_a_broken_drain_call_does_not_kill_the_loop(bus, queue_path, monkeypatch, caplog):
    ch = SensesChannel(bus=bus, queue_path=str(queue_path))
    real_drain = ch.drain
    calls = {"n": 0}

    def flaky_drain(limit=32):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("drain is broken")
        return real_drain(limit)

    monkeypatch.setattr(ch, "drain", flaky_drain)
    with caplog.at_level("ERROR", logger="hai_senses.channel"):
        ch.connect(poll_s=0.01)
        try:
            push(ch._queue)
            assert wait_for(lambda: len(received(bus)) == 1)
        finally:
            ch.disconnect()
    assert calls["n"] >= 2


# -- triage on the bus -------------------------------------------------------


def test_the_channel_answers_every_sense_event_with_one_decision(channel, queue, bus):
    push(queue, urgency=0.4)
    push(queue, source="watchdog", kind="modified", payload={"path": "/tmp/x"}, urgency=0.95)
    channel.drain()
    assert [d["action"] for d in decisions(bus)] == [ACKNOWLEDGE, REACT]


def test_a_decision_carries_the_taint_of_what_it_judged(channel, queue, bus):
    push(queue, urgency=0.95)
    channel.drain()
    assert decisions(bus)[0]["taint"] == "EXTERNAL"
    assert decisions(bus)[0]["action"] == ESCALATE


def test_a_decision_carries_one_machine_written_sentence(channel, queue, bus):
    push(queue, urgency=0.05)
    channel.drain()
    decision = decisions(bus)[0]
    assert decision["action"] == DROP
    assert decision["reason"] == (
        "dbus-notify/notification scored 0.05, under the 0.35 acknowledge threshold for "
        "dbus-notify, so it is dropped."
    )


def test_a_decision_names_its_app_but_never_carries_the_text(channel, queue, bus):
    push(queue, payload={"app": "Signal", "summary": "Ana", "body": "see you at noon"})
    push(queue, source="activitywatch", kind="afk", payload={"status": "afk"}, urgency=0.2)
    channel.drain()
    first, second = decisions(bus)
    assert first["subject"] == "Signal"
    assert second["subject"] == ""
    assert not any("Ana" in str(v) or "noon" in str(v) for v in first.values())


def test_a_custom_table_changes_the_decisions(queue, bus):
    table = TriageTable(thresholds={DROP: 0.0, ACKNOWLEDGE: 0.9, REACT: 0.95, ESCALATE: 0.99})
    channel = SensesChannel(bus=bus, queue=queue, table=table)
    channel.connect(start_thread=False)
    push(queue, urgency=0.4)
    channel.drain()
    assert decisions(bus)[0]["action"] == DROP


def test_triage_ignores_traffic_from_other_channels(bus):
    from openjarvis.core.events import EventType

    attach_triage(bus)
    bus.publish(EventType.CHANNEL_MESSAGE_RECEIVED, {"channel": "slack", "metadata": {}})
    assert decisions(bus) == []


# -- the change gate, in front of triage --------------------------------------


def test_the_change_gate_suppresses_a_repeated_no_change_reading(channel, queue, bus):
    for t in range(3):
        push(
            queue,
            source="activitywatch",
            kind="afk",
            payload={"status": "afk", "timestamp": str(t)},
            urgency=0.2,
        )
        channel.drain()
    assert len(decisions(bus)) == 1


def test_a_rate_spike_reaches_triage_carrying_a_spike_marker(queue, bus):
    from pronis_senses.change_gate import ChangeGate, SourcePolicy

    gate = ChangeGate(
        policies={"dbus-notify": SourcePolicy(spike_threshold=2, spike_window_s=60.0)}
    )
    channel = SensesChannel(bus=bus, queue=queue, gate=gate)
    channel.connect(start_thread=False)
    push(queue, payload={"body": "one"})
    channel.drain()
    push(queue, payload={"body": "two"})
    channel.drain()
    assert [d["spike"] for d in decisions(bus)] == [False, True]


# -- triage gates the handlers ------------------------------------------------


def test_an_event_triage_drops_never_reaches_a_handler_and_is_still_acked(channel, queue, bus):
    """The drain's own noise floor: ambient telemetry no one asked to act on."""
    seen = []
    channel.on_message(seen.append)
    push(
        queue,
        source="watchdog",
        kind="modified",
        payload={"path": "/tmp/Licensing.md", "mtime": 1757000000},
        urgency=WATCHDOG[ACKNOWLEDGE] / 2,
    )
    channel.drain()
    assert decisions(bus)[0]["action"] == DROP
    assert seen == []
    assert queue.pending() == 0


def test_an_event_that_reaches_the_react_band_hands_the_handler_a_sentence(channel, queue, bus):
    seen = []
    channel.on_message(seen.append)
    push(
        queue,
        source="watchdog",
        kind="modified",
        payload={"path": "/tmp/Licensing.md", "mtime": 1757000000},
        urgency=WATCHDOG[REACT],
    )
    channel.drain()
    assert decisions(bus)[0]["action"] == REACT
    assert len(seen) == 1
    content = seen[0].content
    assert content.startswith(decisions(bus)[0]["reason"])
    assert "path: /tmp/Licensing.md" in content
    assert "{" not in content  # never the raw JSON: it reaches the agent as a user turn
    # The bus still carries what the cockpit reads.
    assert json.loads(received(bus)[0]["content"]) == {
        "path": "/tmp/Licensing.md",
        "mtime": 1757000000,
    }


def test_a_handler_that_raises_on_a_reacted_event_leaves_the_dropped_ones_acked(channel, queue):
    def explode(_message):
        raise RuntimeError("handler is broken")

    channel.on_message(explode)
    watchdog = {"source": "watchdog", "kind": "modified"}
    push(queue, payload={"path": "/tmp/a"}, urgency=WATCHDOG[ACKNOWLEDGE] / 2, **watchdog)
    push(queue, payload={"path": "/tmp/b"}, urgency=WATCHDOG[REACT], **watchdog)
    channel.drain()
    assert queue.pending() == 1  # only the one the handler was woken for replays
