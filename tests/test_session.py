"""Tests for EmulationSession state machine."""

import pytest

from phantom.core.session import EmulationSession, SessionState


def _make_session() -> EmulationSession:
    return EmulationSession(
        target_ip="192.168.100.10",
        findings_path="tests/fixtures/sample_findings.json",
    )


def test_initial_state_is_idle():
    s = _make_session()
    assert s.state == SessionState.IDLE


def test_valid_transition_idle_to_generate(monkeypatch):
    monkeypatch.setattr("phantom.engine.mutation_log.MutationLog.record_transition", lambda *a, **k: None)
    s = _make_session()
    s.transition(SessionState.GENERATE)
    assert s.state == SessionState.GENERATE


def test_invalid_transition_raises(monkeypatch):
    monkeypatch.setattr("phantom.engine.mutation_log.MutationLog.record_transition", lambda *a, **k: None)
    s = _make_session()
    with pytest.raises(ValueError, match="Invalid transition"):
        s.transition(SessionState.SCORE)  # Cannot skip states


def test_full_happy_path(monkeypatch):
    monkeypatch.setattr("phantom.engine.mutation_log.MutationLog.record_transition", lambda *a, **k: None)
    s = _make_session()
    for state in (
        SessionState.GENERATE,
        SessionState.VALIDATE,
        SessionState.EMULATE,
        SessionState.SCORE,
        SessionState.DONE,
    ):
        s.transition(state)
    assert s.state == SessionState.DONE


def test_to_dict_contains_session_id():
    s = _make_session()
    d = s.to_dict()
    assert "session_id" in d
    assert d["state"] == "IDLE"
