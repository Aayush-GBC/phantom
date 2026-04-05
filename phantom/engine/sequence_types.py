"""Core data types for PHANTOM behavioural sequences.

BehaviourSequence and TraceEvent are the primary data contracts shared
between the engine, emulator, scoring, and output layers.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional


@dataclass
class TraceEvent:
    """A single observable behavioural trace emitted during emulation."""

    event_id: str                   # UUID
    event_type: str                 # 'process' | 'network' | 'filesystem' | 'registry'
    timestamp_ns: int               # nanosecond offset from session start
    description: str                # human-readable trace description
    technique_id: str               # ATT&CK technique e.g. 'T1059'
    tactic: str                     # ATT&CK tactic e.g. 'execution'
    destructive: bool = False       # always False after safety gate
    raw_hash: str = ""              # SHA-256 of full event — stored, not raw

    def __post_init__(self) -> None:
        if not self.raw_hash:
            payload = f"{self.event_id}{self.event_type}{self.timestamp_ns}{self.description}"
            self.raw_hash = hashlib.sha256(payload.encode()).hexdigest()

    @classmethod
    def make(
        cls,
        event_type: str,
        description: str,
        technique_id: str,
        tactic: str,
        timestamp_ns: int = 0,
    ) -> "TraceEvent":
        return cls(
            event_id=str(uuid.uuid4()),
            event_type=event_type,
            timestamp_ns=timestamp_ns,
            description=description,
            technique_id=technique_id,
            tactic=tactic,
        )


@dataclass
class BehaviourSequence:
    """A complete emulation sequence generated for one target per run."""

    sequence_id: str
    session_id: str
    target_ip: str                  # must match authorized_cidrs
    target_os: str                  # from artasf findings
    events: List[TraceEvent]
    generated_at: datetime
    llm_model: str                  # recorded for reproducibility
    is_unique: bool = True          # True if sequence hash not seen before
    sequence_hash: str = ""         # SHA-256 of all event raw_hashes concatenated

    def __post_init__(self) -> None:
        if not self.sequence_hash and self.events:
            combined = "".join(e.raw_hash for e in self.events)
            self.sequence_hash = hashlib.sha256(combined.encode()).hexdigest()

    @classmethod
    def make(
        cls,
        session_id: str,
        target_ip: str,
        target_os: str,
        events: List[TraceEvent],
        llm_model: str,
    ) -> "BehaviourSequence":
        return cls(
            sequence_id=str(uuid.uuid4()),
            session_id=session_id,
            target_ip=target_ip,
            target_os=target_os,
            events=events,
            generated_at=datetime.now(timezone.utc),
            llm_model=llm_model,
        )

    def to_dict(self) -> dict:
        return {
            "sequence_id": self.sequence_id,
            "session_id": self.session_id,
            "target_ip": self.target_ip,
            "target_os": self.target_os,
            "generated_at": self.generated_at.isoformat(),
            "llm_model": self.llm_model,
            "is_unique": self.is_unique,
            "sequence_hash": self.sequence_hash,
            "events": [
                {
                    "event_id": e.event_id,
                    "event_type": e.event_type,
                    "timestamp_ns": e.timestamp_ns,
                    "description": e.description,
                    "technique_id": e.technique_id,
                    "tactic": e.tactic,
                    "destructive": e.destructive,
                    "raw_hash": e.raw_hash,
                }
                for e in self.events
            ],
        }


@dataclass
class TacticScore:
    tactic: str
    total: int
    detected: int
    evasion_pct: float


@dataclass
class EvasionReport:
    """Output of evasion_scorer — one report per EmulationSession."""

    session_id: str
    sequence_id: str
    total_traces: int
    detected_traces: int
    evasion_score: float            # (undetected / total) * 100
    tactic_breakdown: List[TacticScore]
    scored_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    scope_note: str = (
        "Score reflects lab-scoped sequences only — "
        "not a general security posture assessment."
    )

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "sequence_id": self.sequence_id,
            "total_traces": self.total_traces,
            "detected_traces": self.detected_traces,
            "evasion_score": self.evasion_score,
            "scored_at": self.scored_at.isoformat(),
            "scope_note": self.scope_note,
            "tactic_breakdown": [
                {
                    "tactic": t.tactic,
                    "total": t.total,
                    "detected": t.detected,
                    "evasion_pct": t.evasion_pct,
                }
                for t in self.tactic_breakdown
            ],
        }
