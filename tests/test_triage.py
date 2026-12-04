"""The triage score table: bands, per-source overrides, and the reason sentence."""

import pytest

from pronis_senses.triage import (
    ACKNOWLEDGE,
    DEFAULT_THRESHOLDS,
    DROP,
    ESCALATE,
    REACT,
    TriageTable,
)


@pytest.fixture
def table():
    return TriageTable()


@pytest.mark.parametrize(
    ("score", "action"),
    [
        (0.00, DROP),
        (0.10, DROP),
        (0.34, DROP),
        (0.35, ACKNOWLEDGE),
        (0.64, ACKNOWLEDGE),
        (0.65, REACT),
        (0.89, REACT),
        (0.90, ESCALATE),
        (1.00, ESCALATE),
    ],
)
def test_the_default_bands_are_the_prd_table(table, score, action):
    assert table.decide("dbus-notify", "notification", score).action == action


def test_the_table_is_config_not_code(table):
    assert table.thresholds == DEFAULT_THRESHOLDS
    custom = TriageTable(thresholds={DROP: 0.0, ACKNOWLEDGE: 0.1, REACT: 0.2, ESCALATE: 0.3})
    assert custom.decide("dbus-notify", "notification", 0.4).action == ESCALATE


def test_a_per_source_threshold_raises_the_bar_for_that_source_only(table):
    # 0.40 acknowledges a notification but is ambient noise from a window watcher.
    assert table.decide("dbus-notify", "notification", 0.40).action == ACKNOWLEDGE
    assert table.decide("activitywatch", "window", 0.40).action == DROP


def test_ambient_sources_cannot_escalate_however_urgent_they_claim_to_be(table):
    assert table.decide("activitywatch", "afk", 1.0).action == REACT
    assert table.decide("watchdog", "modified", 1.0).action == REACT
    assert table.decide("dbus-notify", "notification", 1.0).action == ESCALATE


def test_per_source_overrides_leave_the_untouched_bands_alone(table):
    assert table.for_source("activitywatch")[DROP] == DEFAULT_THRESHOLDS[DROP]
    assert table.for_source("nothing-configured") == DEFAULT_THRESHOLDS


def test_every_decision_carries_one_sentence_naming_its_numbers(table):
    for source, kind, score in [
        ("dbus-notify", "notification", 0.05),
        ("dbus-notify", "notification", 0.40),
        ("dbus-notify", "notification", 0.70),
        ("dbus-notify", "notification", 0.95),
        ("activitywatch", "window", 0.40),
    ]:
        decision = table.decide(source, kind, score)
        assert decision.reason.count(".") >= 1 and decision.reason.endswith(".")
        assert "\n" not in decision.reason
        assert source in decision.reason
        assert kind in decision.reason
        assert f"{score:.2f}" in decision.reason


def test_the_reason_names_the_threshold_that_was_missed(table):
    dropped = table.decide("activitywatch", "window", 0.40)
    assert dropped.reason == (
        "activitywatch/window scored 0.40, under the 0.55 acknowledge threshold for "
        "activitywatch, so it is dropped."
    )
