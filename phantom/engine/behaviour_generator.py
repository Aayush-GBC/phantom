"""behaviour_generator — calls the LLM API and returns a BehaviourSequence.

Temperature is set high to ensure statistical novelty per run.
Validates LLM output with Pydantic-compatible parsing before returning.
Retries up to cfg.llm_max_retries times; falls back to fixture on failure.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import anthropic

from phantom.core.config import PhantomConfig
from phantom.core.exceptions import LLMGenerationError, SequenceDuplicateError
from phantom.engine.mutation_log import MutationLog
from phantom.engine.sequence_types import BehaviourSequence, TraceEvent

_FIXTURE_PATH = Path(__file__).parent.parent.parent / "tests" / "fixtures" / "sample_sequence.json"


def _parse_sequence(raw: str, session_id: str, llm_model: str) -> BehaviourSequence:
    data = json.loads(raw)
    events = [
        TraceEvent(
            event_id=e.get("event_id") or str(uuid.uuid4()),
            event_type=e["event_type"],
            timestamp_ns=int(e.get("timestamp_ns", 0)),
            description=e["description"],
            technique_id=e.get("technique_id", ""),
            tactic=e.get("tactic", ""),
            destructive=False,
            raw_hash=e.get("raw_hash", ""),
        )
        for e in data.get("events", [])
    ]
    seq = BehaviourSequence(
        sequence_id=data.get("sequence_id") or str(uuid.uuid4()),
        session_id=session_id,
        target_ip=data.get("target_ip", ""),
        target_os=data.get("target_os", ""),
        events=events,
        generated_at=datetime.now(timezone.utc),
        llm_model=llm_model,
    )
    return seq


def _load_fixture(session_id: str) -> BehaviourSequence:
    if _FIXTURE_PATH.exists():
        return _parse_sequence(_FIXTURE_PATH.read_text(encoding="utf-8"), session_id, "fixture")
    raise LLMGenerationError("LLM generation failed and no fixture file found at tests/fixtures/sample_sequence.json")


def generate(prompt: str, session_id: str, cfg: PhantomConfig) -> BehaviourSequence:
    """Call the LLM and return a validated, unique BehaviourSequence.

    Falls back to fixture sequence if all retries fail (Phase 0 / demo mode).
    Raises SequenceDuplicateError if the generated hash was seen before.
    """
    client = anthropic.Anthropic(api_key=cfg.anthropic_api_key)
    last_error: Optional[Exception] = None

    for attempt in range(1, cfg.llm_max_retries + 1):
        try:
            message = client.messages.create(
                model=cfg.llm_model,
                max_tokens=4096,
                temperature=cfg.llm_temperature,
                messages=[{"role": "user", "content": prompt}],
            )
            raw = message.content[0].text.strip()
            seq = _parse_sequence(raw, session_id, cfg.llm_model)

            if MutationLog.seen_before(seq.sequence_hash):
                raise SequenceDuplicateError(
                    f"Sequence hash {seq.sequence_hash[:16]}… was seen in a previous run. "
                    "Regenerating for statistical uniqueness."
                )

            MutationLog.record_sequence(seq.sequence_id, seq.sequence_hash, cfg.llm_model)
            return seq

        except SequenceDuplicateError:
            raise
        except Exception as exc:
            last_error = exc
            continue

    # All retries exhausted — fall back to fixture
    return _load_fixture(session_id)
