"""findings_writer — writes phantom_findings.json in artasf-compatible schema.

Writes to artifacts/ only — no external transmission.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from phantom.engine.sequence_types import BehaviourSequence, EvasionReport
from phantom.scoring.detection_mapper import get_gap_summary


def write_findings(
    sequence: BehaviourSequence,
    report: EvasionReport,
    output_dir: str = "artifacts",
) -> Path:
    """Write phantom_findings.json to *output_dir* in artasf Finding schema.

    Returns the path to the written file.
    """
    out_path = Path(output_dir) / "phantom_findings.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "schema_version": "1.0",
        "generated_by": "PHANTOM",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope_note": report.scope_note,
        "target_info": {
            "ip": sequence.target_ip,
            "os": sequence.target_os,
        },
        "evasion_report": report.to_dict(),
        "sequence": sequence.to_dict(),
        "detection_gaps": get_gap_summary(),
    }

    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path
