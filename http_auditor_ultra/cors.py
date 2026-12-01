"""Active CORS probing with hostile Origin values.

Reading ``Access-Control-Allow-Origin`` passively misses the exploitable
cases. This module sends requests with an attacker origin, a ``null`` origin
and lookalike origins, then evaluates reflection and credential pairing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Mapping
from urllib.parse import urlparse

from http_auditor_ultra.client import AuditClient
from http_auditor_ultra.utils import Finding

logger = logging.getLogger(__name__)

REF_CORS = "https://portswigger.net/web-security/cors"

EVIL_ORIGIN = "https://evil-auditor-test.example"


@dataclass
class CorsResult:
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def evaluate_cors_response(
    origin_sent: str,
    headers: Mapping[str, str],
    *,
    kind: str = "simple",
) -> tuple[str, str] | None:
    """Evaluate one CORS response.

    Returns ``(severity, description)`` when the response is a
    misconfiguration, else ``None``. Pure function — unit-testable.
    """
    h = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    acao = h.get("access-control-allow-origin")
    acac = h.get("access-control-allow-credentials", "").lower() == "true"
    if not acao:
        return None
    if acao == origin_sent and origin_sent not in ("null",):
        if acac:
            return (
                "critical",
                f"{kind} request: arbitrary Origin {origin_sent} is reflected "
                "with Access-Control-Allow-Credentials: true — any website can "
                "read authenticated responses.",
            )
        return (
            "high",
            f"{kind} request: arbitrary Origin {origin_sent} is reflected in "
            "Access-Control-Allow-Origin.",
        )
    if acao == "null" and origin_sent == "null":
        if acac:
            return (
                "high",
                f"{kind} request: Origin 'null' is trusted with credentials — "
                "sandboxed iframes and file:// pages can read responses.",
            )
        return (
            "medium",
            f"{kind} request: Origin 'null' is trusted.",
        )
    if acao == "*" and acac:
        return (
            "high",
            f"{kind} request: wildcard Access-Control-Allow-Origin combined "
            "with credentials (browsers block the read, but the configuration "
            "is broken and leaks via non-credentialed paths).",
        )
    return None


async def check_cors(client: AuditClient, url: str) -> CorsResult:
    """Probe *url* with hostile origins (simple GET + preflight OPTIONS)."""
    result = CorsResult()
    host = urlparse(url).hostname or ""
    origins = [
        EVIL_ORIGIN,
        "null",
        f"https://{host}.evil-auditor.example",
        f"https://evil-{host}",
    ]
    result.details["tested_origins"] = origins

    for origin in origins:
        response = await client.get(url, headers={"Origin": origin})
        if response is None:
            continue
        verdict = evaluate_cors_response(origin, response.headers, kind="simple")
        if verdict:
            severity, description = verdict
            result.findings.append(Finding(
                module="cors",
                title=f"CORS misconfiguration (Origin: {origin})",
                severity=severity,
                evidence=description,
                remediation="Reflect only an explicit allow-list of origins; "
                            "never reflect arbitrary Origin values, and never "
                            "combine reflection or 'null' with credentials. "
                            "Add 'Vary: Origin' when responses vary by origin.",
                reference=REF_CORS,
            ))

    preflight = await client.options(url, headers={
        "Origin": EVIL_ORIGIN,
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization",
    })
    if preflight is not None:
        verdict = evaluate_cors_response(
            EVIL_ORIGIN, preflight.headers, kind="preflight"
        )
        if verdict:
            severity, description = verdict
            result.findings.append(Finding(
                module="cors",
                title="CORS preflight reflects an attacker origin",
                severity=severity,
                evidence=description,
                remediation="Apply the same origin allow-list to preflight "
                            "(OPTIONS) responses as to actual responses.",
                reference=REF_CORS,
            ))

    if not result.findings:
        result.details["verdict"] = "no misconfiguration detected"
    return result
