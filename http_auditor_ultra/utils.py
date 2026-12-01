"""Shared data types and helpers for HTTP Auditor Ultra."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from importlib import resources
from urllib.parse import urlparse

# Severity ordering, most severe first. Lower rank == more severe.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK: dict[str, int] = {name: rank for rank, name in enumerate(SEVERITIES)}


@dataclass
class Finding:
    """A single audit observation.

    Every finding carries human-readable *evidence* (what was actually seen on
    the wire) and a *remediation* snippet, plus a *confidence* label so that
    inferred results are never presented as confirmed ones.
    """

    module: str
    title: str
    severity: str = "info"
    evidence: str = ""
    remediation: str = ""
    confidence: str = "high"  # high | medium | low
    reference: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity!r}")

    @property
    def key(self) -> str:
        """Stable identity used by the diff engine."""
        return f"{self.module}::{self.title}"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TechMatch:
    """A fingerprinted product, optionally with a version."""

    name: str
    version: str | None = None
    confidence: str = "medium"  # high | medium | low
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def severity_at_or_above(severity: str, threshold: str) -> bool:
    """True when *severity* is at least as severe as *threshold*."""
    return SEVERITY_RANK[severity] <= SEVERITY_RANK[threshold]


def grade_for_score(score: int) -> str:
    """Letter grade for a 0-100 score."""
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    if score >= 50:
        return "E"
    return "F"


def normalize_url(target: str) -> str:
    """Turn a bare domain or partial URL into an absolute http(s) URL."""
    target = target.strip()
    if not target:
        raise ValueError("empty target")
    if "://" not in target:
        target = "https://" + target
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"could not parse host from target: {target!r}")
    return target


def host_of(url: str) -> str:
    """Hostname (lower-cased, no port) of a URL or bare domain."""
    if "://" not in url:
        url = "https://" + url
    return (urlparse(url).hostname or "").lower()


def body_digest(text: str) -> str:
    """Short stable digest of a response body, for soft-404 comparison."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def load_wordlist(name: str) -> list[str]:
    """Load a bundled wordlist from ``http_auditor_ultra/data``."""
    try:
        text = (
            resources.files("http_auditor_ultra")
            .joinpath("data", name)
            .read_text(encoding="utf-8")
        )
    except (FileNotFoundError, ModuleNotFoundError):
        return []
    words: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            words.append(line)
    return words


_VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


def extract_version(text: str) -> str | None:
    """Pull the first dotted version number out of a header/banner string."""
    match = _VERSION_RE.search(text or "")
    return match.group(1) if match else None
