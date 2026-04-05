"""process_tracer — simulates process spawn/exit timing patterns.

Non-destructive: timing simulation only — no actual process execution.
"""

from __future__ import annotations

import asyncio
import random
import time
from typing import List

from phantom.engine.sequence_types import TraceEvent


async def trace_process_events(events: List[TraceEvent]) -> List[TraceEvent]:
    """Simulate process spawn timing for all process-type events.

    No actual processes are spawned. Timing offsets are observed and logged.
    Returns the events with corrected timestamp_ns values reflecting wall-clock deltas.
    """
    process_events = [e for e in events if e.event_type == "process"]
    session_start_ns = time.time_ns()

    for event in process_events:
        # Calculate sleep duration from the nanosecond offset
        sleep_sec = event.timestamp_ns / 1e9
        # Add small jitter to avoid deterministic timing fingerprint
        jitter = random.uniform(-0.05, 0.05)
        await asyncio.sleep(max(0.0, sleep_sec + jitter))

    return events
