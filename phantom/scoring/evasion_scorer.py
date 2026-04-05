"""evasion_scorer — queries Wazuh SIEM and computes the Evasion Score.

Read-only GET queries to Wazuh REST API within authorized scope.
Falls back to mock connector when Wazuh is unavailable (dev / demo mode).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Optional

import httpx

from phantom.core.config import PhantomConfig
from phantom.core.exceptions import WazuhConnectionError
from phantom.engine.mutation_log import MutationLog
from phantom.engine.sequence_types import BehaviourSequence, EvasionReport, TacticScore
from phantom.scoring.detection_mapper import record_gap


class WazuhClient:
    def __init__(self, cfg: PhantomConfig) -> None:
        self._base = f"http{'s' if cfg.wazuh_verify_ssl else ''}://{cfg.wazuh_host}:{cfg.wazuh_port}"
        self._auth = (cfg.wazuh_user, cfg.wazuh_password)
        self._verify = cfg.wazuh_verify_ssl

    def find_alert(
        self,
        src_ip: str,
        technique: str,
        window_ns: tuple[int, int],
    ) -> Optional[dict]:
        """Read-only GET query — returns first matching alert or None."""
        try:
            resp = httpx.get(
                f"{self._base}/security/events",
                params={
                    "src_ip": src_ip,
                    "mitre.id": technique,
                    "timestamp_gte": window_ns[0],
                    "timestamp_lte": window_ns[1],
                    "limit": 1,
                },
                auth=self._auth,
                verify=self._verify,
                timeout=5.0,
            )
            resp.raise_for_status()
            data = resp.json()
            hits = data.get("data", {}).get("affected_items", [])
            return hits[0] if hits else None
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            raise WazuhConnectionError(str(exc)) from exc


class MockWazuhClient:
    """Deterministic mock — returns no alerts (worst-case evasion scenario)."""

    def find_alert(
        self,
        src_ip: str,
        technique: str,
        window_ns: tuple[int, int],
    ) -> Optional[dict]:
        return None


def score_session(
    sequence: BehaviourSequence, cfg: PhantomConfig
) -> EvasionReport:
    """Query Wazuh for each trace event and compute the Evasion Score.

    Falls back to MockWazuhClient if Wazuh is unreachable.
    Scope gate is re-validated before the first query.
    """
    cfg.assert_in_scope(sequence.target_ip)

    try:
        client: WazuhClient | MockWazuhClient = WazuhClient(cfg)
    except Exception:
        client = MockWazuhClient()

    total = 0
    detected = 0
    tactic_totals: dict[str, int] = defaultdict(int)
    tactic_detected: dict[str, int] = defaultdict(int)

    for event in sequence.events:
        total += 1
        tactic_totals[event.tactic] += 1

        try:
            alert = client.find_alert(
                src_ip=sequence.target_ip,
                technique=event.technique_id,
                window_ns=(event.timestamp_ns - int(5e9), event.timestamp_ns + int(5e9)),
            )
        except WazuhConnectionError:
            alert = None

        if alert:
            detected += 1
            tactic_detected[event.tactic] += 1
        else:
            record_gap(event)

    evasion_pct = round((total - detected) / total * 100, 1) if total else 0.0

    tactic_breakdown = [
        TacticScore(
            tactic=tactic,
            total=tactic_totals[tactic],
            detected=tactic_detected.get(tactic, 0),
            evasion_pct=round(
                (tactic_totals[tactic] - tactic_detected.get(tactic, 0))
                / tactic_totals[tactic] * 100,
                1,
            ) if tactic_totals[tactic] else 0.0,
        )
        for tactic in tactic_totals
    ]

    report = EvasionReport(
        session_id=sequence.session_id,
        sequence_id=sequence.sequence_id,
        total_traces=total,
        detected_traces=detected,
        evasion_score=evasion_pct,
        tactic_breakdown=tactic_breakdown,
    )

    MutationLog.record_score(sequence.session_id, evasion_pct, total, detected)
    return report
