"""EmulationSession — state machine for a single PHANTOM run.

States: IDLE → GENERATE → VALIDATE → EMULATE → SCORE → DONE
Each transition is written to the HMAC audit log in mutation_log.py.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Optional

from phantom.engine.sequence_types import BehaviourSequence, EvasionReport


class SessionState(str, Enum):
    IDLE = "IDLE"
    GENERATE = "GENERATE"
    VALIDATE = "VALIDATE"
    EMULATE = "EMULATE"
    SCORE = "SCORE"
    DONE = "DONE"
    FAILED = "FAILED"


_VALID_TRANSITIONS: dict[SessionState, set[SessionState]] = {
    SessionState.IDLE:     {SessionState.GENERATE},
    SessionState.GENERATE: {SessionState.VALIDATE, SessionState.FAILED},
    SessionState.VALIDATE: {SessionState.EMULATE, SessionState.FAILED},
    SessionState.EMULATE:  {SessionState.SCORE, SessionState.FAILED},
    SessionState.SCORE:    {SessionState.DONE, SessionState.FAILED},
    SessionState.DONE:     set(),
    SessionState.FAILED:   set(),
}


class EmulationSession:
    """Tracks state and artifacts for one PHANTOM emulation run."""

    def __init__(self, target_ip: str, findings_path: str) -> None:
        self.session_id: str = str(uuid.uuid4())
        self.target_ip: str = target_ip
        self.findings_path: str = findings_path
        self.state: SessionState = SessionState.IDLE
        self.started_at: datetime = datetime.now(timezone.utc)
        self.sequence: Optional[BehaviourSequence] = None
        self.report: Optional[EvasionReport] = None
        self._transitions: list[dict] = []

    def transition(self, new_state: SessionState) -> None:
        """Advance to *new_state*, enforcing allowed transitions."""
        allowed = _VALID_TRANSITIONS.get(self.state, set())
        if new_state not in allowed:
            raise ValueError(
                f"Invalid transition: {self.state} → {new_state}. "
                f"Allowed: {allowed}"
            )
        record = {
            "from": self.state.value,
            "to": new_state.value,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        self._transitions.append(record)

        # Write to HMAC audit log
        from phantom.engine.mutation_log import MutationLog
        MutationLog.record_transition(self.session_id, record)

        self.state = new_state

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "target_ip": self.target_ip,
            "findings_path": self.findings_path,
            "state": self.state.value,
            "started_at": self.started_at.isoformat(),
            "transitions": self._transitions,
            "sequence_id": self.sequence.sequence_id if self.sequence else None,
            "evasion_score": self.report.evasion_score if self.report else None,
        }
