"""Tests for PhantomConfig scope gate."""

import pytest
from unittest.mock import patch


def _make_cfg(cidrs=None, authorized_ip="192.168.100.10"):
    from phantom.core.config import PhantomConfig
    with patch.object(PhantomConfig, "model_validate_roe_and_expiry", lambda self: self, create=True):
        cfg = PhantomConfig.model_construct(
            authorized_cidrs=cidrs or ["192.168.100.0/24"],
            roe_hash="deadbeef" * 8,
            engagement_expiry="",
            anthropic_api_key="",
            llm_model="test",
            llm_temperature=1.0,
            llm_max_retries=3,
            engagement_name="TEST",
            findings_path="",
            output_dir="artifacts",
            wazuh_host="127.0.0.1",
            wazuh_port=55000,
            wazuh_user="wazuh",
            wazuh_password="",
            wazuh_verify_ssl=False,
            dry_run=True,
        )
    return cfg


def test_in_scope_ip_passes():
    cfg = _make_cfg()
    assert cfg.is_in_scope("192.168.100.10") is True


def test_out_of_scope_ip_fails():
    cfg = _make_cfg()
    assert cfg.is_in_scope("10.0.0.1") is False


def test_assert_in_scope_raises_for_out_of_scope():
    from phantom.core.exceptions import ScopeError
    cfg = _make_cfg()
    with pytest.raises(ScopeError):
        cfg.assert_in_scope("10.0.0.1")
