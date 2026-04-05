"""PhantomConfig — scope manifest, emulation profile, LLM endpoint.

Loaded from environment variables / .env file via pydantic-settings.
Raises on missing RoE hash or expired engagement date.
"""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from ipaddress import IPv4Network, ip_address
from pathlib import Path
from typing import List

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from phantom.core.exceptions import RoEError, ScopeError


class PhantomConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- LLM settings ---
    anthropic_api_key: str = ""
    llm_model: str = "claude-sonnet-4-6"
    llm_temperature: float = 1.0        # High temperature for sequence novelty
    llm_max_retries: int = 3

    # --- Engagement / scope ---
    engagement_name: str = "PHANTOM-LAB"
    authorized_cidrs: List[str] = ["192.168.100.0/24"]
    roe_hash: str = ""                   # SHA-256 of signed RoE document
    engagement_expiry: str = ""          # ISO date "YYYY-MM-DD" — empty = no expiry

    # --- artasf integration ---
    findings_path: str = "artifacts/findings.json"
    output_dir: str = "artifacts"

    # --- Wazuh integration ---
    wazuh_host: str = "127.0.0.1"
    wazuh_port: int = 55000
    wazuh_user: str = "wazuh"
    wazuh_password: str = ""
    wazuh_verify_ssl: bool = False

    # --- Emulation profile ---
    dry_run: bool = False                # If True, skip network simulation

    @field_validator("authorized_cidrs", mode="before")
    @classmethod
    def parse_cidrs(cls, v: object) -> List[str]:
        if isinstance(v, str):
            return [c.strip() for c in v.split(",") if c.strip()]
        return v

    @model_validator(mode="after")
    def validate_roe_and_expiry(self) -> "PhantomConfig":
        if not self.roe_hash:
            raise RoEError(
                "PHANTOM requires a signed Rules of Engagement document hash "
                "(ROE_HASH env var). Obtain written authorization before running."
            )
        if self.engagement_expiry:
            expiry = date.fromisoformat(self.engagement_expiry)
            if date.today() > expiry:
                raise RoEError(
                    f"Engagement expired on {expiry}. "
                    "Renew written authorization before continuing."
                )
        return self

    def is_in_scope(self, ip: str) -> bool:
        """Return True if *ip* falls within any authorized CIDR."""
        try:
            addr = ip_address(ip)
            return any(
                addr in IPv4Network(cidr, strict=False)
                for cidr in self.authorized_cidrs
            )
        except ValueError:
            return False

    def assert_in_scope(self, ip: str) -> None:
        """Raise ScopeError if *ip* is not in authorized scope."""
        if not self.is_in_scope(ip):
            raise ScopeError(
                f"Target {ip!r} is not within authorized CIDRs: "
                f"{self.authorized_cidrs}. "
                "Expand the authorized_cidrs config or obtain authorization."
            )
