"""Audit configuration: defaults, YAML loading and CLI overrides."""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

import yaml


@dataclass
class AuditConfig:
    """Runtime configuration for one audit run."""

    timeout: float = 30.0
    max_retries: int = 3
    backoff_factor: float = 0.5
    max_concurrent: int = 10
    rate_limit_delay: float = 0.0
    verify_ssl: bool = True
    follow_redirects: bool = True

    # Module toggles (active/heavier modules are opt-in)
    fingerprint_enabled: bool = True
    tls_enabled: bool = True
    cors_enabled: bool = False
    cve_enabled: bool = False
    subdomain_enum_enabled: bool = False
    port_scan_enabled: bool = False
    path_discovery_enabled: bool = False

    custom_ports: list[int] | None = None
    subdomain_wordlist: str | None = None
    path_wordlist: str | None = None

    fail_on: str = "high"
    log_level: str = "INFO"

    @classmethod
    def from_yaml(cls, path: str | Path) -> "AuditConfig":
        """Build a config from a YAML file; unknown keys are ignored."""
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError(f"config file {path} must contain a YAML mapping")
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})

    def apply_overrides(self, **overrides: Any) -> "AuditConfig":
        """Set fields from CLI flags, skipping ``None`` values."""
        known = {f.name for f in fields(self)}
        for key, value in overrides.items():
            if value is not None and key in known:
                setattr(self, key, value)
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DEFAULT_PORTS: list[int] = [80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9090, 9443]
