"""Tests for config loading and overrides."""

from http_auditor_ultra.config import AuditConfig


def test_defaults():
    config = AuditConfig()
    assert config.timeout == 30.0
    assert config.fail_on == "high"
    assert config.cors_enabled is False
    assert config.tls_enabled is True


def test_from_yaml(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("timeout: 5\nfail_on: medium\nunknown_key: true\n")
    config = AuditConfig.from_yaml(path)
    assert config.timeout == 5
    assert config.fail_on == "medium"


def test_apply_overrides_skips_none():
    config = AuditConfig()
    config.apply_overrides(timeout=9.0, max_concurrent=None, cors_enabled=True)
    assert config.timeout == 9.0
    assert config.max_concurrent == 10
    assert config.cors_enabled is True
