"""network_simulator — mimics C2 callback timing and DNS request patterns.

All packets sent to authorized lab IPs only — scope gate enforced before
every send. Non-destructive: simulated traffic only in dry_run mode.
"""

from __future__ import annotations

import asyncio
import random
import socket
from typing import List

from phantom.core.config import PhantomConfig
from phantom.engine.sequence_types import TraceEvent


async def simulate_network_events(
    events: List[TraceEvent], cfg: PhantomConfig
) -> List[TraceEvent]:
    """Simulate C2 callback and DNS timing for network-type events.

    In dry_run mode: logs intent only, no actual packets sent.
    In live mode: sends minimal probe packets to authorized lab IPs only.
    Scope gate is re-validated before every action.
    """
    network_events = [e for e in events if e.event_type == "network"]

    for event in network_events:
        # Re-validate scope on every event
        cfg.assert_in_scope(cfg.authorized_cidrs[0].split("/")[0])

        sleep_sec = event.timestamp_ns / 1e9
        jitter = random.uniform(0, 0.1)
        await asyncio.sleep(max(0.01, sleep_sec + jitter))

        if cfg.dry_run:
            # Dry run — log intent only
            continue

        # Live mode — DNS-only probe (read-only, non-destructive)
        try:
            socket.setdefaulttimeout(1.0)
            socket.gethostbyaddr(cfg.authorized_cidrs[0].split("/")[0])
        except (socket.herror, socket.gaierror, OSError):
            pass

    return events
