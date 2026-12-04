"""The change gate: per-source no-change suppression and spike detection."""

from pronis_senses.change_gate import ChangeGate, SourcePolicy


def test_the_first_sighting_of_a_source_always_forwards():
    gate = ChangeGate()
    decision = gate.evaluate("activitywatch", "afk", {"status": "not-afk"}, now=0.0)
    assert decision.forward is True
    assert decision.spike is False


def test_a_steady_state_stream_wakes_nothing():
    gate = ChangeGate()
    payload = lambda t: {"status": "not-afk", "timestamp": str(t), "duration": t}  # noqa: E731
    first = gate.evaluate("activitywatch", "afk", payload(0), now=0.0)
    assert first.forward is True
    ticks = [
        gate.evaluate("activitywatch", "afk", payload(t), now=float(t))
        for t in range(5, 250, 5)
    ]
    assert all(not d.forward for d in ticks)


def test_ignored_keys_never_count_as_a_change():
    gate = ChangeGate()
    gate.evaluate("watchdog", "modified", {"path": "/tmp/x", "mtime": 1.0}, now=0.0)
    # Past the queue's own 60s dedup window, but the mtime tick alone isn't content.
    repeat = gate.evaluate("watchdog", "modified", {"path": "/tmp/x", "mtime": 61.0}, now=61.0)
    assert repeat.forward is False


def test_a_real_content_change_passes():
    gate = ChangeGate()
    gate.evaluate("activitywatch", "afk", {"status": "not-afk"}, now=0.0)
    changed = gate.evaluate("activitywatch", "afk", {"status": "afk"}, now=5.0)
    assert changed.forward is True
    assert changed.spike is False


def test_a_repeat_is_allowed_through_again_once_the_interval_elapses():
    policy = SourcePolicy(min_interval_s=10.0)
    gate = ChangeGate(policies={"x": policy})
    payload = {"a": 1}
    first = gate.evaluate("x", "k", payload, now=0.0)
    still_within = gate.evaluate("x", "k", payload, now=5.0)
    past_interval = gate.evaluate("x", "k", payload, now=11.0)
    assert first.forward is True
    assert still_within.forward is False
    assert past_interval.forward is True


def test_a_spike_passes_even_when_content_repeats_and_carries_a_marker():
    policy = SourcePolicy(spike_threshold=3, spike_window_s=10.0, min_interval_s=1000.0)
    gate = ChangeGate(policies={"noisy": policy})
    payload = {"status": "ok"}
    d0 = gate.evaluate("noisy", "tick", payload, now=0.0)
    d1 = gate.evaluate("noisy", "tick", payload, now=1.0)
    d2 = gate.evaluate("noisy", "tick", payload, now=2.0)
    assert (d0.forward, d0.spike) == (True, False)
    assert (d1.forward, d1.spike) == (False, False)  # only 2 arrivals so far, below threshold
    assert (d2.forward, d2.spike) == (True, True)  # 3rd arrival trips the rate threshold
    assert "spike" in d2.reason


def test_a_spike_ages_out_of_the_window():
    policy = SourcePolicy(spike_threshold=2, spike_window_s=10.0)
    gate = ChangeGate(policies={"x": policy})
    gate.evaluate("x", "k", {"n": 1}, now=0.0)
    # Long past the first arrival's window, so only this one is in range: no spike.
    d = gate.evaluate("x", "k", {"n": 2}, now=100.0)
    assert d.spike is False


def test_unconfigured_sources_are_never_throttled_by_default():
    gate = ChangeGate()
    payload = {"body": "hi"}
    decisions = [
        gate.evaluate("dbus-notify", "notification", payload, now=float(t)) for t in range(5)
    ]
    assert all(d.forward is True and d.spike is False for d in decisions)


def test_policy_for_falls_back_to_the_conservative_default():
    gate = ChangeGate()
    assert gate.policy_for("something-unconfigured").min_interval_s == 0.0
    assert gate.policy_for("something-unconfigured").spike_threshold == 0
