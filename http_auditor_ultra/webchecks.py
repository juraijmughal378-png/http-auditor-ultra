"""Well-known file checks: security.txt (RFC 9116), robots.txt, sitemap.xml,
plus homepage HTML checks for mixed content and missing SRI.

The security.txt validator is a pure function so it can be unit-tested
offline; the fetchers are thin async wrappers around it.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from http_auditor_ultra.client import AuditClient
from http_auditor_ultra.utils import Finding

logger = logging.getLogger(__name__)

REF_SEC_TXT = "https://www.rfc-editor.org/rfc/rfc9116.html"


@dataclass
class WebChecksResult:
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Parse security.txt fields into ``{field: [values...]}``."""
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, _, value = line.partition(":")
        fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def validate_security_txt(
    text: str,
    *,
    now: datetime | None = None,
) -> tuple[list[Finding], dict]:
    """Validate security.txt content per RFC 9116. Pure function."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    fields = parse_security_txt(text)
    details: dict = {"fields": fields}

    contacts = fields.get("contact", [])
    if not contacts:
        findings.append(Finding(
            module="webchecks", title="security.txt has no Contact field",
            severity="medium",
            evidence="RFC 9116 requires at least one Contact URI.",
            remediation="Add e.g. `Contact: mailto:security@example.com` or a "
                        "disclosure-form URL.",
            reference=REF_SEC_TXT,
        ))
    expires_values = fields.get("expires", [])
    if not expires_values:
        findings.append(Finding(
            module="webchecks", title="security.txt has no Expires field",
            severity="medium",
            evidence="RFC 9116 requires an Expires timestamp.",
            remediation="Add `Expires: <date one year or less in the future>` "
                        "in RFC 3339 format.",
            reference=REF_SEC_TXT,
        ))
    else:
        raw = expires_values[0]
        details["expires"] = raw
        try:
            expiry = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry < now:
                findings.append(Finding(
                    module="webchecks", title="security.txt has expired",
                    severity="medium",
                    evidence=f"Expires: {raw} — an expired file is treated as "
                             "invalid by researchers.",
                    remediation="Update Expires to a date within the next year.",
                    reference=REF_SEC_TXT,
                ))
            elif (expiry - now).days > 366:
                findings.append(Finding(
                    module="webchecks", title="security.txt Expires is over a year ahead",
                    severity="info",
                    evidence=f"Expires: {raw}.",
                    remediation="RFC 9116 recommends an expiry under one year.",
                    reference=REF_SEC_TXT,
                ))
        except ValueError:
            findings.append(Finding(
                module="webchecks", title="security.txt Expires is not RFC 3339",
                severity="low",
                evidence=f"Expires: {raw!r} could not be parsed.",
                remediation="Use e.g. 2027-01-01T00:00:00Z.",
                reference=REF_SEC_TXT,
            ))
    return findings, details


async def check_security_txt(client: AuditClient, base_url: str) -> WebChecksResult:
    """Fetch and validate security.txt at the well-known and legacy paths."""
    result = WebChecksResult()
    base = base_url.rstrip("/") + "/"
    for candidate in (".well-known/security.txt", "security.txt"):
        response = await client.get(urljoin(base, candidate))
        if response is not None and response.status_code == 200 \
                and "text/html" not in response.headers.get("content-type", ""):
            findings, details = validate_security_txt(response.text)
            result.findings.extend(findings)
            result.details["security_txt"] = {
                "url": str(response.url),
                **details,
            }
            if not findings:
                result.findings.append(Finding(
                    module="webchecks", title="Valid security.txt present",
                    severity="info",
                    evidence=f"Found at {response.url} with Contact and "
                             "unexpired Expires.",
                    remediation="",
                ))
            return result
    result.findings.append(Finding(
        module="webchecks", title="No security.txt found",
        severity="low",
        evidence="Neither /.well-known/security.txt nor /security.txt "
                 "returned a valid file.",
        remediation="Publish a security.txt per RFC 9116 so researchers can "
                    "report vulnerabilities responsibly.",
        reference=REF_SEC_TXT,
    ))
    result.details["security_txt"] = None
    return result


_INTERESTING_DISALLOW = re.compile(
    r"(admin|login|api|internal|private|config|backup|dashboard|manage)",
    re.IGNORECASE,
)


async def check_robots_and_sitemap(client: AuditClient, base_url: str) -> WebChecksResult:
    """Presence + content notes for robots.txt and sitemap.xml."""
    result = WebChecksResult()
    base = base_url.rstrip("/") + "/"

    robots = await client.get(urljoin(base, "robots.txt"))
    if robots is not None and robots.status_code == 200:
        disallows = []
        sitemaps = []
        for line in robots.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    disallows.append(path)
            elif line.lower().startswith("sitemap:"):
                sitemaps.append(line.split(":", 1)[1].strip())
        interesting = [d for d in disallows if _INTERESTING_DISALLOW.search(d)]
        result.details["robots_txt"] = {
            "disallow_count": len(disallows),
            "sitemaps": sitemaps,
        }
        result.findings.append(Finding(
            module="webchecks", title="robots.txt present",
            severity="info",
            evidence=f"{len(disallows)} Disallow rule(s)"
                     + (f"; sitemaps: {', '.join(sitemaps[:3])}" if sitemaps else "")
                     + ".",
            remediation="",
        ))
        if interesting:
            result.findings.append(Finding(
                module="webchecks",
                title="robots.txt discloses sensitive-looking paths",
                severity="info",
                evidence="Disallow entries of interest: "
                         + ", ".join(interesting[:8]),
                remediation="robots.txt is public — never rely on it to hide "
                            "sensitive paths; protect them with authentication.",
                confidence="medium",
            ))
    else:
        result.details["robots_txt"] = None

    sitemap = await client.get(urljoin(base, "sitemap.xml"))
    if sitemap is not None and sitemap.status_code == 200:
        count = sitemap.text.count("<loc>")
        result.details["sitemap_xml"] = {"url_count": count}
        result.findings.append(Finding(
            module="webchecks", title="sitemap.xml present",
            severity="info",
            evidence=f"sitemap.xml lists ~{count} URL(s).",
            remediation="",
        ))
    else:
        result.details["sitemap_xml"] = None
    return result


_TAG_RE = re.compile(r"<(script|link|img|iframe|audio|video|source)\b[^>]*>", re.IGNORECASE)
_ATTR_RE = {
    "src": re.compile(r'src\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE),
    "href": re.compile(r'href\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE),
}


def analyze_homepage_html(html: str, page_url: str) -> WebChecksResult:
    """Passive HTML checks: mixed content and subresource integrity (SRI)."""
    result = WebChecksResult()
    is_https = page_url.lower().startswith("https://")
    page_host = urlparse(page_url).hostname or ""
    mixed: list[str] = []
    missing_sri: list[str] = []

    for match in _TAG_RE.finditer(html):
        tag_text = match.group(0)
        tag = match.group(1).lower()
        attr = "href" if tag == "link" else "src"
        attr_match = _ATTR_RE[attr].search(tag_text)
        if not attr_match:
            continue
        resource = attr_match.group(1)
        if is_https and resource.lower().startswith("http://"):
            mixed.append(resource)
        if tag in ("script", "link"):
            resource_host = urlparse(resource).hostname
            is_external = bool(resource_host) and resource_host != page_host
            is_stylesheet = tag == "script" or "stylesheet" in tag_text.lower()
            if is_external and is_stylesheet and "integrity=" not in tag_text.lower():
                missing_sri.append(resource)

    if mixed:
        result.findings.append(Finding(
            module="webchecks", title="Mixed content on HTTPS page",
            severity="medium",
            evidence=f"{len(mixed)} subresource(s) loaded over http://, e.g. "
                     f"{mixed[0][:100]}",
            remediation="Serve all subresources over HTTPS (or as "
                        "protocol-relative URLs on HTTPS hosts).",
            reference="https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
        ))
    result.details["mixed_content"] = mixed[:10]
    if missing_sri:
        result.findings.append(Finding(
            module="webchecks",
            title="External scripts/styles without Subresource Integrity",
            severity="low",
            evidence=f"{len(missing_sri)} external subresource(s) lack an "
                     f"integrity attribute, e.g. {missing_sri[0][:100]}",
            remediation="Add integrity=\"sha384-…\" (and crossorigin) to "
                        "third-party script/style tags.",
            reference="https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
        ))
    result.details["missing_sri"] = missing_sri[:10]
    return result
