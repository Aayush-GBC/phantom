"""registry_reader — Windows registry read simulation for host-based detection.

Read-only registry queries only — no key creation or modification.
Skipped silently on non-Windows platforms.
"""

from __future__ import annotations

import asyncio
import platform
import random
from typing import List

from phantom.engine.sequence_types import TraceEvent

# Registry keys commonly read by malware for environment fingerprinting
_COMMON_READ_KEYS: list[tuple[int, str]] = []

if platform.system() == "Windows":
    try:
        import winreg
        _COMMON_READ_KEYS = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services"),
            (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ]
    except ImportError:
        pass


async def trace_registry_events(events: List[TraceEvent]) -> List[TraceEvent]:
    """Simulate registry read patterns for registry-type events.

    Read-only queries — no key creation or modification.
    Silently skipped on non-Windows platforms.
    """
    reg_events = [e for e in events if e.event_type == "registry"]

    for event in reg_events:
        sleep_sec = event.timestamp_ns / 1e9
        jitter = random.uniform(0, 0.05)
        await asyncio.sleep(max(0.01, sleep_sec + jitter))

        if platform.system() != "Windows" or not _COMMON_READ_KEYS:
            continue

        import winreg
        hive, key_path = random.choice(_COMMON_READ_KEYS)
        try:
            with winreg.OpenKey(hive, key_path, access=winreg.KEY_READ) as key:
                winreg.QueryInfoKey(key)
        except (FileNotFoundError, PermissionError, OSError):
            pass

    return events
