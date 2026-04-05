"""report_section — produces the evasion section for the artasf PDF report.

Read-only artasf report integration — no modification of artasf code.
"""

from __future__ import annotations

from pathlib import Path

from phantom.engine.sequence_types import EvasionReport
from phantom.scoring.detection_mapper import get_gap_summary


_SECTION_TEMPLATE = """\
<section id="phantom-evasion">
  <h2>PHANTOM — Evasion Assessment</h2>
  <p class="scope-note">{scope_note}</p>

  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Total traces emitted</td><td>{total_traces}</td></tr>
    <tr><td>Detected by SIEM/EDR</td><td>{detected_traces}</td></tr>
    <tr><td>Evasion Score</td><td><strong>{evasion_score}%</strong></td></tr>
  </table>

  <h3>Tactic Breakdown</h3>
  <table>
    <tr><th>Tactic</th><th>Total</th><th>Detected</th><th>Evasion %</th></tr>
    {tactic_rows}
  </table>

  <h3>Detection Gaps</h3>
  <ul>
    {gap_items}
  </ul>
</section>
"""


def render_html_section(report: EvasionReport) -> str:
    """Return an HTML section string suitable for embedding in the artasf report."""
    tactic_rows = "\n    ".join(
        f"<tr><td>{t.tactic}</td><td>{t.total}</td>"
        f"<td>{t.detected}</td><td>{t.evasion_pct}%</td></tr>"
        for t in report.tactic_breakdown
    )

    gaps = get_gap_summary()
    gap_items = "\n    ".join(
        f"<li><strong>{g['technique_id']}</strong> — {g['missed_count']} missed "
        f"({g['tactic']}): {g['sample_description']}</li>"
        for g in gaps
    ) or "<li>No detection gaps recorded.</li>"

    return _SECTION_TEMPLATE.format(
        scope_note=report.scope_note,
        total_traces=report.total_traces,
        detected_traces=report.detected_traces,
        evasion_score=report.evasion_score,
        tactic_rows=tactic_rows,
        gap_items=gap_items,
    )


def write_html_section(report: EvasionReport, output_dir: str = "artifacts") -> Path:
    """Write the rendered HTML section to *output_dir*/phantom_report_section.html."""
    out_path = Path(output_dir) / "phantom_report_section.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_section(report), encoding="utf-8")
    return out_path
