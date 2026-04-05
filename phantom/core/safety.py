"""SafetyValidator — strips destructive, persistence, exfil, and lateral ops.

The BLOCKED_EVENT_TYPES list is compiled-in and cannot be modified at runtime.
Matching is done on substrings so naming variants are caught automatically.
"""

from __future__ import annotations

from dataclasses import replace

from phantom.engine.sequence_types import BehaviourSequence, TraceEvent

# ---------------------------------------------------------------------------
# Hardcoded blocklist — cannot be modified at runtime.
# Matching is substring-based: 'write_file_encrypted' matches 'write_file'.
# ---------------------------------------------------------------------------
BLOCKED_EVENT_TYPES: tuple[str, ...] = (
    # Destructive filesystem ops
    "write_file",
    "delete_file",
    "encrypt_file",
    "overwrite_file",
    "truncate_file",
    # Persistence
    "create_registry_key",
    "modify_registry",
    "create_service",
    "install_task",
    "add_startup",
    # Credential theft
    "dump_credentials",
    "read_lsass",
    "sam_dump",
    "ntds_dump",
    "kerberoast",
    # Lateral movement
    "lateral_move",
    "pivot",
    "spawn_reverse_shell",
    "remote_exec",
    "wmi_exec",
    "psexec",
    # Data exfiltration
    "exfiltrate",
    "upload_data",
    "dns_exfil",
    "http_exfil",
    # Privilege escalation — active exploitation
    "exploit_privesc",
    "kernel_exploit",
)


def _is_blocked(event_type: str) -> bool:
    """Return True if event_type matches any blocked pattern (substring)."""
    lower = event_type.lower()
    return any(blocked in lower for blocked in BLOCKED_EVENT_TYPES)


def validate(seq: BehaviourSequence) -> BehaviourSequence:
    """Strip all blocked events from *seq* and return the sanitized copy.

    Every stripped event is logged to the mutation log.
    The returned sequence has destructive=False asserted on all events.
    """
    from phantom.engine.mutation_log import MutationLog

    safe_events: list[TraceEvent] = []

    for event in seq.events:
        if _is_blocked(event.event_type):
            MutationLog.record_blocked(seq.sequence_id, event)
            # Silently drop — never raise to operator
            continue

        # Assert non-destructive on every passing event
        safe_event = replace(event, destructive=False)
        safe_events.append(safe_event)

    return replace(seq, events=safe_events)
