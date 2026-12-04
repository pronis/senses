"""The durable queue: taint, at-least-once drain, dedup window, restart."""

import threading

from conftest import event_body

from pronis_senses.event import SenseEvent
from pronis_senses.queue import SenseQueue


def make(**over) -> SenseEvent:
    return SenseEvent.parse(event_body(**over))


def test_taint_is_stamped_on_every_stored_event(queue):
    queue.append(make())
    queue.append(make(source="activitywatch", kind="afk", payload={"state": "afk"}))
    assert [q.event.taint for q in queue.lease()] == ["EXTERNAL", "EXTERNAL"]


def test_a_caller_cannot_ask_for_a_weaker_taint(queue):
    body = event_body()
    body["taint"] = "TRUSTED"
    queue.append(SenseEvent.parse(body))
    assert queue.lease()[0].event.taint == "EXTERNAL"


def test_dedup_suppresses_a_repeat_inside_the_window(queue):
    first, deduped = queue.append(make(), now=1_000.0)
    assert deduped is False
    again, deduped = queue.append(make(), now=1_059.0)
    assert (again, deduped) == (first, True)
    assert len(queue.lease(now=1_059.0)) == 1


def test_dedup_lets_the_same_event_back_in_after_60s(queue):
    first, _ = queue.append(make(), now=1_000.0)
    second, deduped = queue.append(make(), now=1_061.0)
    assert deduped is False
    assert second != first
    assert len(queue.lease(now=1_061.0)) == 2


def test_dedup_is_keyed_on_source_kind_and_payload(queue):
    queue.append(make(), now=1_000.0)
    for over in (
        {"source": "watchdog"},
        {"kind": "notification-closed"},
        {"payload": {"app": "Signal", "body": "different"}},
    ):
        _, deduped = queue.append(make(**over), now=1_001.0)
        assert deduped is False, over
    # Urgency and sender are not part of the key: the same content is the same event.
    _, deduped = queue.append(make(urgency=0.9, sender="alex"), now=1_001.0)
    assert deduped is True


def test_an_unacked_lease_is_delivered_again(queue):
    queue.append(make(), now=1_000.0)
    leased = queue.lease(lease_s=30.0, now=1_000.0)
    assert len(leased) == 1
    assert queue.lease(now=1_010.0) == []
    redelivered = queue.lease(now=1_031.0)
    assert [q.id for q in redelivered] == [q.id for q in leased]


def test_an_acked_event_is_never_delivered_again(queue):
    queue.append(make(), now=1_000.0)
    leased = queue.lease(now=1_000.0)
    queue.ack([q.id for q in leased])
    assert queue.lease(now=2_000.0) == []
    assert queue.pending() == 0


def test_a_restart_loses_nothing(queue_path):
    q = SenseQueue(queue_path)
    q.append(make(), now=1_000.0)
    q.append(make(kind="notification-closed"), now=1_000.0)
    leased = q.lease(now=1_000.0)
    q.ack([leased[0].id])
    q.close()  # the process dies here, one event acked and one still in flight

    q = SenseQueue(queue_path)
    survivors = q.lease(now=1_100.0)
    assert [s.event.kind for s in survivors] == ["notification-closed"]
    assert survivors[0].event.payload == {"app": "Signal", "body": "hi"}
    assert survivors[0].event.taint == "EXTERNAL"
    q.close()


def test_purge_keeps_the_dedup_window_intact(queue):
    queue.append(make(), now=1_000.0)
    queue.ack([q.id for q in queue.lease(now=1_000.0)])
    assert queue.purge_acked(now=1_030.0) == 0
    _, deduped = queue.append(make(), now=1_030.0)
    assert deduped is True
    assert queue.purge_acked(now=1_200.0) == 1


def test_concurrent_appends_from_many_threads_all_land(queue):
    # Mirrors ThreadingHTTPServer: every POST calls queue.append on its own
    # thread against the one shared connection (ingest.py do_POST).
    n_threads = 8
    results: list[int] = [-1] * n_threads
    errors: list[BaseException] = []

    def worker(i: int) -> None:
        try:
            event_id, deduped = queue.append(
                make(kind=f"notification-{i}", payload={"app": "Signal", "body": str(i)})
            )
            assert deduped is False
            results[i] = event_id
        except BaseException as exc:  # noqa: BLE001 — capture to report from the main thread
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, errors
    assert all(r != -1 for r in results)
    assert queue.pending() == n_threads
