"""OSINT-lite harvesting: emails and social/profile links from homepage HTML.

Clearly labelled as passive, public-data collection — nothing here goes
beyond what any visitor's browser already downloads.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from http_auditor_ultra.utils import Finding

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_OBFUSCATED_RE = re.compile(
    r"([A-Za-z0-9._%+-]+)\s*(?:\[at\]|\(at\)|\s+at\s+)\s*([A-Za-z0-9.-]+)"
    r"\s*(?:\[dot\]|\(dot\)|\s+dot\s+)\s*([A-Za-z]{2,})",
    re.IGNORECASE,
)
_HREF_RE = re.compile(r'href\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_SOCIAL_DOMAINS = (
    "twitter.com", "x.com", "linkedin.com", "github.com", "gitlab.com",
    "facebook.com", "instagram.com", "youtube.com", "t.me", "discord.gg",
    "discord.com", "mastodon.social", "bsky.app",
)
_ASSET_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".ico")


@dataclass
class HarvestResult:
    emails: list[str] = field(default_factory=list)
    social_links: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def harvest_html(html: str, page_url: str) -> HarvestResult:
    """Extract emails and social links from *html* (pure function)."""
    result = HarvestResult()
    page_host = urlparse(page_url).hostname or ""

    emails = set()
    for match in _EMAIL_RE.finditer(html or ""):
        candidate = match.group(0)
        if candidate.lower().endswith(_ASSET_EXTENSIONS):
            continue
        if candidate.lower().startswith(("sentry", "wixpress", "example")):
            continue
        emails.add(candidate)
    for match in _OBFUSCATED_RE.finditer(html or ""):
        emails.add(f"{match.group(1)}@{match.group(2)}.{match.group(3)}".lower())
    result.emails = sorted(emails)

    social = set()
    for href in _HREF_RE.findall(html or ""):
        host = urlparse(href).hostname or ""
        if any(host == d or host.endswith("." + d) for d in _SOCIAL_DOMAINS):
            if host != page_host:
                social.add(href)
    result.social_links = sorted(social)

    result.details = {
        "emails": result.emails,
        "social_links": result.social_links,
        "module_note": "OSINT-lite: passive extraction from public homepage HTML only.",
    }
    if result.emails:
        result.findings.append(Finding(
            module="harvester",
            title=f"{len(result.emails)} email address(es) exposed on homepage",
            severity="info",
            evidence=", ".join(result.emails[:8]),
            remediation="Public contact addresses are normal; avoid publishing "
                        "personal/staff addresses that enable phishing and "
                        "credential stuffing.",
        ))
    if result.social_links:
        result.findings.append(Finding(
            module="harvester",
            title=f"{len(result.social_links)} social/profile link(s) on homepage",
            severity="info",
            evidence=", ".join(result.social_links[:6]),
            remediation="",
        ))
    return result
