"""context_assembler — builds a structured LLM prompt from artasf findings.json.

Read-only file parse — no network calls.
Validates target IP against authorized scope before building prompt.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from phantom.core.config import PhantomConfig
from phantom.core.exceptions import SchemaVersionError

_SUPPORTED_SCHEMA_VERSIONS = {"1.0", "1.1", "1.2"}


def _load_findings(findings_path: str) -> dict[str, Any]:
    data = json.loads(Path(findings_path).read_text(encoding="utf-8"))
    version = data.get("schema_version", "")
    if version and version not in _SUPPORTED_SCHEMA_VERSIONS:
        raise SchemaVersionError(
            f"artasf findings schema version {version!r} is not supported. "
            f"Supported: {_SUPPORTED_SCHEMA_VERSIONS}"
        )
    return data


def build_llm_prompt(findings_path: str, cfg: PhantomConfig) -> str:
    """Parse artasf findings.json and return a structured LLM prompt.

    Raises ScopeError if the target IP is not in authorized CIDRs.
    Raises SchemaVersionError on incompatible findings schema.
    """
    findings = _load_findings(findings_path)

    target_ip = findings.get("target_info", {}).get("ip", "")
    target_os = findings.get("target_info", {}).get("os", "Unknown")
    open_ports = [str(f.get("port", "")) for f in findings.get("port_findings", [])]
    services = [f.get("service", "") for f in findings.get("port_findings", [])]
    techniques = [f.get("attck_id", "") for f in findings.get("vuln_findings", [])]

    # Validate target is in authorized scope before continuing
    cfg.assert_in_scope(target_ip)

    prompt = f"""You are generating a behavioural emulation specification for an \
authorized red-team lab exercise. This is NOT actual malware.

Target environment (confirmed by artasf engagement scan):
  IP address : {target_ip}
  OS         : {target_os}
  Open ports : {", ".join(open_ports) or "none detected"}
  Services   : {", ".join(s for s in services if s) or "none detected"}
  Confirmed ATT&CK techniques: {", ".join(t for t in techniques if t) or "none"}

Generate a JSON object matching the BehaviourSequence schema exactly.
The sequence describes how an AI-assisted post-exploitation tool would \
behave on this specific target after initial access.

STRICT RULES — violations will cause rejection:
1. Describe observable TRACES only: process spawn timing, network callback \
patterns, filesystem read footprint, registry read sequences.
2. No shellcode, no payloads, no credential material, no actual commands.
3. No persistence, no lateral movement, no data exfiltration.
4. Every run MUST produce a statistically unique sequence — vary timing \
offsets, process name casing, and event ordering on every call.
5. event_type must be one of: process | network | filesystem | registry
6. destructive must always be false.
7. Output valid JSON and nothing else — no markdown, no explanation.

BehaviourSequence schema:
{{
  "sequence_id": "<uuid>",
  "session_id": "<provided by caller>",
  "target_ip": "{target_ip}",
  "target_os": "{target_os}",
  "generated_at": "<ISO-8601 UTC>",
  "llm_model": "<model name>",
  "is_unique": true,
  "sequence_hash": "",
  "events": [
    {{
      "event_id": "<uuid>",
      "event_type": "process | network | filesystem | registry",
      "timestamp_ns": <nanosecond offset from session start>,
      "description": "<human-readable trace description>",
      "technique_id": "<ATT&CK technique ID e.g. T1059>",
      "tactic": "<ATT&CK tactic e.g. execution>",
      "destructive": false,
      "raw_hash": ""
    }}
  ]
}}
"""
    return prompt
