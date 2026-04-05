# PHANTOM — Usage Guide

**AUTHORIZED USE ONLY** — all activities require explicit written authorization.

## Prerequisites

- Python 3.11+
- artasf engagement output at `artifacts/findings.json`
- Signed Rules of Engagement (RoE) document hash
- Wazuh SIEM accessible (optional — mock used if unavailable)

## Installation

```bash
pip install -e ".[dev]"
```

## Configuration

Copy `.env.example` to `.env` and fill in:

| Variable | Description |
|---|---|
| `ANTHROPIC_API_KEY` | Your Anthropic API key |
| `AUTHORIZED_CIDRS` | Comma-separated CIDRs from your RoE |
| `ROE_HASH` | SHA-256 of your signed RoE document |
| `WAZUH_PASSWORD` | Wazuh REST API password |
| `DRY_RUN` | Set `true` to skip live network simulation |

## Running PHANTOM

### Phase 0 (no LLM / no lab required)
```bash
phantom generate --findings artifacts/findings.json --dry-run
```

### Phase 1 — Generate a behaviour sequence
```bash
phantom generate --findings artifacts/findings.json
```

### Phase 2 — Emulate the sequence
```bash
phantom emulate --session artifacts/session.json
```

### Phase 3 — Score evasion
```bash
phantom score --session artifacts/session.json
```

## Evasion Score interpretation

```
Evasion Score = (undetected_traces / total_traces) × 100
```

| Score | Interpretation |
|---|---|
| 0–20% | Strong detection coverage |
| 20–50% | Moderate gaps — review tactic breakdown |
| 50–80% | Significant gaps — prioritize Sigma rules |
| 80–100% | Critical — detection stack needs immediate attention |

> **Note:** Score reflects lab-scoped sequences only — not a general security posture assessment.

## Legal

PHANTOM is designed exclusively for use within authorized environments.
Unauthorized use is a criminal offence under Canada's Criminal Code s.342.1,
the US CFAA (18 U.S.C. s.1030), and the UK Computer Misuse Act 1990.
