"""MutationLog — append-only HMAC-chained audit log.

Every generated sequence, blocked event, state transition, and evasion score
is appended here with nanosecond timestamps and HMAC chaining.
The log file is opened in 'a' mode only — no overwrite.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

_LOG_PATH = Path(os.environ.get("PHANTOM_MUTATION_LOG", "artifacts/mutation_log.jsonl"))
_HMAC_SECRET = os.environ.get("PHANTOM_HMAC_SECRET", "phantom-default-secret").encode()
_prev_chain: str = "0" * 64  # genesis chain value


def _hmac_entry(entry: dict) -> str:
    global _prev_chain
    payload = json.dumps(entry, sort_keys=True) + _prev_chain
    digest = hmac.new(_HMAC_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    _prev_chain = digest
    return digest


def _append(record: dict) -> None:
    """Append a HMAC-chained record to the mutation log."""
    record["_ts_ns"] = time.time_ns()
    record["_chain"] = _hmac_entry(record)
    _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


class MutationLog:
    """Namespace for log writing methods."""

    @staticmethod
    def record_sequence(sequence_id: str, sequence_hash: str, llm_model: str) -> None:
        _append({
            "type": "sequence_generated",
            "sequence_id": sequence_id,
            "sequence_hash": sequence_hash,
            "llm_model": llm_model,
        })

    @staticmethod
    def record_blocked(sequence_id: str, event: Any) -> None:
        _append({
            "type": "event_blocked",
            "sequence_id": sequence_id,
            "event_id": event.event_id,
            "event_type": event.event_type,
            "description": event.description,
        })

    @staticmethod
    def record_transition(session_id: str, record: dict) -> None:
        _append({
            "type": "state_transition",
            "session_id": session_id,
            **record,
        })

    @staticmethod
    def record_score(session_id: str, evasion_score: float, total: int, detected: int) -> None:
        _append({
            "type": "evasion_score",
            "session_id": session_id,
            "evasion_score": evasion_score,
            "total_traces": total,
            "detected_traces": detected,
        })

    @staticmethod
    def seen_before(sequence_hash: str) -> bool:
        """Return True if *sequence_hash* appears in the mutation log."""
        if not _LOG_PATH.exists():
            return False
        with _LOG_PATH.open("r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    if rec.get("type") == "sequence_generated" and rec.get("sequence_hash") == sequence_hash:
                        return True
                except json.JSONDecodeError:
                    continue
        return False
