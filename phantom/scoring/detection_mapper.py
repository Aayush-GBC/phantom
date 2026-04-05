"""detection_mapper — maps undetected traces to ATT&CK techniques.

Uses offline ATT&CK JSON lookup — no external API calls.
Produces a gap list with Sigma rule suggestions for each undetected technique.
"""

from __future__ import annotations

from collections import defaultdict
from typing import List

from phantom.engine.sequence_types import TraceEvent

# In-memory gap accumulator for current session
_gaps: dict[str, list[TraceEvent]] = defaultdict(list)


def record_gap(event: TraceEvent) -> None:
    """Record an undetected event for later gap analysis."""
    _gaps[event.technique_id].append(event)


def get_gap_summary() -> List[dict]:
    """Return a list of detection gaps with Sigma rule suggestions."""
    summary = []
    for technique_id, events in _gaps.items():
        summary.append({
            "technique_id": technique_id,
            "tactic": events[0].tactic if events else "",
            "missed_count": len(events),
            "sample_description": events[0].description if events else "",
            "sigma_suggestion": _suggest_sigma(technique_id, events),
        })
    return summary


def clear_gaps() -> None:
    """Reset the gap accumulator between sessions."""
    _gaps.clear()


def _suggest_sigma(technique_id: str, events: List[TraceEvent]) -> str:
    """Return a minimal Sigma rule stub for the given technique."""
    event_types = list({e.event_type for e in events})
    return (
        f"title: Detect {technique_id} ({', '.join(event_types)})\n"
        f"status: experimental\n"
        f"logsource:\n"
        f"  category: {'process_creation' if 'process' in event_types else 'network_connection'}\n"
        f"detection:\n"
        f"  selection:\n"
        f"    mitre_attack_technique: '{technique_id}'\n"
        f"  condition: selection\n"
        f"level: medium\n"
        f"tags:\n"
        f"  - attack.{technique_id.lower()}\n"
    )
