"""Tests for SafetyValidator — every blocked event type must be caught."""

import pytest
from dataclasses import replace

from phantom.core.safety import BLOCKED_EVENT_TYPES, validate
from phantom.engine.sequence_types import BehaviourSequence, TraceEvent
from datetime import datetime, timezone


def _make_seq(event_type: str) -> BehaviourSequence:
    event = TraceEvent.make(
        event_type=event_type,
        description=f"test event: {event_type}",
        technique_id="T1059",
        tactic="execution",
        timestamp_ns=100_000_000,
    )
    return BehaviourSequence.make(
        session_id="test-session",
        target_ip="192.168.100.10",
        target_os="Ubuntu 22.04",
        events=[event],
        llm_model="test",
    )


@pytest.mark.parametrize("blocked_type", BLOCKED_EVENT_TYPES)
def test_blocked_events_stripped(blocked_type: str):
    seq = _make_seq(blocked_type)
    safe = validate(seq)
    assert len(safe.events) == 0, f"Expected {blocked_type!r} to be stripped"


def test_safe_events_pass_through():
    for safe_type in ("process", "network", "filesystem", "registry"):
        seq = _make_seq(safe_type)
        safe = validate(seq)
        assert len(safe.events) == 1, f"{safe_type!r} should not be stripped"


def test_destructive_flag_cleared():
    event = TraceEvent.make(
        event_type="process",
        description="safe process event",
        technique_id="T1059",
        tactic="execution",
    )
    # Manually set destructive=True to simulate a bad generator
    event = replace(event, destructive=True)
    seq = BehaviourSequence.make("s1", "192.168.100.10", "Ubuntu", [event], "test")
    safe = validate(seq)
    assert safe.events[0].destructive is False


def test_variant_names_blocked():
    """Naming variants like 'write_file_encrypted' must still match 'write_file'."""
    for variant in ("write_file_encrypted", "delete_file_all", "dump_credentials_v2"):
        seq = _make_seq(variant)
        safe = validate(seq)
        assert len(safe.events) == 0, f"Variant {variant!r} should be blocked"
