"""filesystem_tracer — safe read-only filesystem touch patterns.

Mimics malware filesystem footprint using read-only opens only.
No file writes outside artifacts/. Non-destructive by construction.
"""

from __future__ import annotations

import asyncio
import random
from pathlib import Path
from typing import List

from phantom.engine.sequence_types import TraceEvent

# Paths that are commonly read by malware for reconnaissance
_COMMON_READ_TARGETS: list[Path] = [
    Path("/etc/passwd"),
    Path("/etc/hostname"),
    Path("/proc/version"),
    Path("/proc/net/tcp"),
]


async def trace_filesystem_events(events: List[TraceEvent]) -> List[TraceEvent]:
    """Simulate filesystem read patterns for filesystem-type events.

    Read-only opens only — no file writes outside artifacts/.
    """
    fs_events = [e for e in events if e.event_type == "filesystem"]

    for event in fs_events:
        sleep_sec = event.timestamp_ns / 1e9
        jitter = random.uniform(0, 0.05)
        await asyncio.sleep(max(0.01, sleep_sec + jitter))

        # Attempt a read-only open of a safe common target
        target = random.choice(_COMMON_READ_TARGETS)
        try:
            if target.exists():
                target.read_bytes()
        except (PermissionError, OSError):
            pass  # Expected on Windows — trace is still recorded

    return events
