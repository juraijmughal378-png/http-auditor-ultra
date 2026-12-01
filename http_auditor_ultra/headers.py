"""Deep security-header analysis with a parsed-CSP scoring engine.

Presence-only grading is the failure mode of 2024-era header scanners: a CSP
of ``default-src * 'unsafe-inline'`` scores full marks there. This module
parses the policy directive-by-directive and deducts for what the policy
actually allows, following the MDN HTTP Observatory deduction model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Mapping

from http_auditor_ultra.utils import Finding, grade_for_score

REF_CSP = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP"
REF_HEADERS = "https://owasp.org/www-project-secure-headers/"

_SIX_MONTHS = 15_768_000
_ONE_YEAR = 31_536_000


@dataclass
class HeaderResult:
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    details: dict[str, dict] = field(default_factory=dict)


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a CSP header value into ``{directive: [sources...]}``."""
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        policy[tokens[0].lower()] = [t for t in tokens[1:]]
    return policy


def _effective(policy: dict[str, list[str]], *names: str) -> list[str] | None:
    for name in names:
        if name in policy:
            return policy[name]
    return None


def _has_nonce_or_hash(sources: list[str]) -> bool:
    return any(
        s.startswith("'nonce-") or s.startswith("'sha256-") or s.startswith("'sha384-")
        or s.startswith("'sha512-")
        for s in sources
    )


def analyze_headers(
    headers: Mapping[str, str],
    url: str,
    *,
    has_cookies: bool = False,
) -> HeaderResult:
    """Score the security headers of one response.

    ``headers`` is any case-insensitive-ish mapping; keys are normalised here.
    """
    h = {str(k).lower(): str(v) for k, v in headers.items()}
    is_https = url.lower().startswith("https://")
    findings: list[Finding] = []
    details: dict[str, dict] = {}
    score = 100

    def deduct(points: int) -> None:
        nonlocal score
        score -= points

    def record(name: str, value: str | None) -> None:
        details[name] = {
            "status": "present" if value else "missing",
            "value": value,
        }

    # ------------------------------------------------------------------ CSP
    csp = h.get("content-security-policy")
    csp_ro = h.get("content-security-policy-report-only")
    record("content-security-policy", csp)
    if csp_ro and not csp:
        findings.append(Finding(
            module="headers",
            title="Content-Security-Policy is Report-Only (not enforced)",
            severity="high",
            evidence=f"Content-Security-Policy-Report-Only: {csp_ro[:120]}",
            remediation="Rename the header to Content-Security-Policy once the "
                        "policy is verified; a Report-Only policy blocks nothing.",
            reference=REF_CSP,
        ))
        deduct(25)
    elif not csp:
        findings.append(Finding(
            module="headers",
            title="Content-Security-Policy header missing",
            severity="high",
            evidence="No Content-Security-Policy header in response.",
            remediation="Add e.g.: Content-Security-Policy: default-src 'self'; "
                        "script-src 'self'; object-src 'none'; base-uri 'self'; "
                        "frame-ancestors 'self'",
            reference=REF_CSP,
        ))
        deduct(25)
    else:
        policy = parse_csp(csp)
        script_sources = _effective(policy, "script-src", "default-src") or []
        if "'unsafe-inline'" in script_sources and not _has_nonce_or_hash(script_sources) \
                and "'strict-dynamic'" not in script_sources:
            findings.append(Finding(
                module="headers",
                title="CSP allows 'unsafe-inline' scripts",
                severity="high",
                evidence=f"script-src/default-src contains 'unsafe-inline': {csp[:160]}",
                remediation="Remove 'unsafe-inline' from script-src; use nonces "
                            "('nonce-…') or hashes, ideally with 'strict-dynamic'.",
                reference=REF_CSP,
            ))
            deduct(20)
        if "'unsafe-eval'" in script_sources:
            findings.append(Finding(
                module="headers",
                title="CSP allows 'unsafe-eval'",
                severity="medium",
                evidence="script-src/default-src contains 'unsafe-eval'.",
                remediation="Remove 'unsafe-eval'; refactor code that needs eval().",
                reference=REF_CSP,
            ))
            deduct(10)
        if "*" in script_sources:
            findings.append(Finding(
                module="headers",
                title="CSP script sources allow any origin (wildcard)",
                severity="high",
                evidence=f"script-src/default-src contains '*': {csp[:160]}",
                remediation="Restrict script-src to 'self' and named trusted hosts.",
                reference=REF_CSP,
            ))
            deduct(15)
        if any(s in script_sources for s in ("data:", "blob:")):
            findings.append(Finding(
                module="headers",
                title="CSP script sources allow data:/blob: URLs",
                severity="low",
                evidence="script-src/default-src contains data: or blob:.",
                remediation="Remove data:/blob: from script sources.",
                reference=REF_CSP,
            ))
            deduct(5)
        if any(s.startswith("http:") for s in script_sources):
            findings.append(Finding(
                module="headers",
                title="CSP script sources allow plain HTTP",
                severity="low",
                evidence="script-src/default-src contains an http: source.",
                remediation="Use https: or explicit HTTPS hosts in script sources.",
                reference=REF_CSP,
            ))
            deduct(5)
        style_sources = _effective(policy, "style-src", "default-src") or []
        if "'unsafe-inline'" in style_sources and not _has_nonce_or_hash(style_sources):
            findings.append(Finding(
                module="headers",
                title="CSP allows 'unsafe-inline' styles",
                severity="low",
                evidence="style-src/default-src contains 'unsafe-inline'.",
                remediation="Move inline styles to stylesheets or use nonces/hashes.",
                reference=REF_CSP,
            ))
            deduct(5)
        object_sources = _effective(policy, "object-src", "default-src")
        if object_sources is None or "'none'" not in object_sources:
            findings.append(Finding(
                module="headers",
                title="CSP does not set object-src 'none'",
                severity="low",
                evidence="Neither object-src nor default-src restricts plugins.",
                remediation="Add: object-src 'none'",
                reference=REF_CSP,
            ))
            deduct(5)
        if "base-uri" not in policy:
            findings.append(Finding(
                module="headers",
                title="CSP does not restrict base-uri",
                severity="info",
                evidence="No base-uri directive in the policy.",
                remediation="Add: base-uri 'self'",
                reference=REF_CSP,
            ))
        if "'strict-dynamic'" in script_sources:
            findings.append(Finding(
                module="headers",
                title="CSP uses 'strict-dynamic' (modern best practice)",
                severity="info",
                evidence="script-src contains 'strict-dynamic'.",
                remediation="",
                confidence="high",
            ))
        if _has_nonce_or_hash(script_sources):
            findings.append(Finding(
                module="headers",
                title="CSP uses nonces/hashes for inline scripts",
                severity="info",
                evidence="script-src contains a nonce or hash source.",
                remediation="",
            ))

    # ------------------------------------------------------------------ HSTS
    hsts = h.get("strict-transport-security")
    record("strict-transport-security", hsts)
    if is_https:
        if not hsts:
            findings.append(Finding(
                module="headers",
                title="Strict-Transport-Security header missing",
                severity="high",
                evidence="HTTPS response without an HSTS header.",
                remediation="Add: Strict-Transport-Security: max-age=31536000; "
                            "includeSubDomains; preload",
                reference=REF_HEADERS,
            ))
            deduct(20)
        else:
            match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            max_age = int(match.group(1)) if match else None
            if max_age is None:
                findings.append(Finding(
                    module="headers",
                    title="HSTS header has no parseable max-age",
                    severity="medium",
                    evidence=f"Strict-Transport-Security: {hsts[:120]}",
                    remediation="Use: max-age=31536000; includeSubDomains; preload",
                    reference=REF_HEADERS,
                ))
                deduct(10)
            elif max_age < _SIX_MONTHS:
                findings.append(Finding(
                    module="headers",
                    title="HSTS max-age is below six months",
                    severity="medium",
                    evidence=f"max-age={max_age} (< {_SIX_MONTHS}).",
                    remediation="Raise max-age to at least 31536000 (one year).",
                    reference=REF_HEADERS,
                ))
                deduct(10)
            if "includesubdomains" not in hsts.lower().replace(" ", ""):
                findings.append(Finding(
                    module="headers",
                    title="HSTS does not include subdomains",
                    severity="low",
                    evidence=f"Strict-Transport-Security: {hsts[:120]}",
                    remediation="Add includeSubDomains once all subdomains serve HTTPS.",
                    reference=REF_HEADERS,
                ))
                deduct(3)
            elif max_age is not None and max_age >= _ONE_YEAR and "preload" in hsts.lower():
                findings.append(Finding(
                    module="headers",
                    title="HSTS is preload-ready",
                    severity="info",
                    evidence=f"Strict-Transport-Security: {hsts[:120]}",
                    remediation="Optionally submit the domain to hstspreload.org.",
                ))

    # ------------------------------------------------------- X-Content-Type
    xcto = h.get("x-content-type-options")
    record("x-content-type-options", xcto)
    if not xcto:
        findings.append(Finding(
            module="headers",
            title="X-Content-Type-Options header missing",
            severity="medium",
            evidence="No X-Content-Type-Options header in response.",
            remediation="Add: X-Content-Type-Options: nosniff",
            reference=REF_HEADERS,
        ))
        deduct(5)
    elif xcto.strip().lower() != "nosniff":
        findings.append(Finding(
            module="headers",
            title="X-Content-Type-Options is not 'nosniff'",
            severity="medium",
            evidence=f"X-Content-Type-Options: {xcto[:80]}",
            remediation="Set: X-Content-Type-Options: nosniff",
            reference=REF_HEADERS,
        ))
        deduct(5)

    # --------------------------------------------------------- Clickjacking
    xfo = h.get("x-frame-options")
    record("x-frame-options", xfo)
    frame_ancestors = None
    if csp:
        frame_ancestors = parse_csp(csp).get("frame-ancestors")
    if not xfo and not frame_ancestors:
        findings.append(Finding(
            module="headers",
            title="No clickjacking protection (X-Frame-Options / frame-ancestors)",
            severity="medium",
            evidence="Neither X-Frame-Options nor CSP frame-ancestors is set.",
            remediation="Add: X-Frame-Options: SAMEORIGIN and/or CSP "
                        "frame-ancestors 'self'.",
            reference=REF_HEADERS,
        ))
        deduct(10)
    elif xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN") \
            and not xfo.strip().upper().startswith("ALLOW-FROM"):
        findings.append(Finding(
            module="headers",
            title="X-Frame-Options has an unrecognised value",
            severity="low",
            evidence=f"X-Frame-Options: {xfo[:80]}",
            remediation="Use DENY or SAMEORIGIN.",
            reference=REF_HEADERS,
        ))
        deduct(3)

    # -------------------------------------------------------- Referrer-Policy
    referrer = h.get("referrer-policy")
    record("referrer-policy", referrer)
    if not referrer:
        findings.append(Finding(
            module="headers",
            title="Referrer-Policy header missing",
            severity="low",
            evidence="No Referrer-Policy header in response.",
            remediation="Add: Referrer-Policy: strict-origin-when-cross-origin",
            reference=REF_HEADERS,
        ))
        deduct(5)
    elif "unsafe-url" in referrer.lower():
        findings.append(Finding(
            module="headers",
            title="Referrer-Policy is 'unsafe-url'",
            severity="low",
            evidence=f"Referrer-Policy: {referrer[:80]}",
            remediation="Use strict-origin-when-cross-origin or no-referrer.",
            reference=REF_HEADERS,
        ))
        deduct(3)

    # --------------------------------------------------- Cross-origin policy
    coop = h.get("cross-origin-opener-policy")
    record("cross-origin-opener-policy", coop)
    if not coop:
        findings.append(Finding(
            module="headers",
            title="Cross-Origin-Opener-Policy header missing",
            severity="low",
            evidence="No COOP header; window.opener cross-origin access is possible.",
            remediation="Add: Cross-Origin-Opener-Policy: same-origin",
            reference=REF_HEADERS,
        ))
        deduct(3)
    coep = h.get("cross-origin-embedder-policy")
    record("cross-origin-embedder-policy", coep)
    if not coep:
        findings.append(Finding(
            module="headers",
            title="Cross-Origin-Embedder-Policy header missing",
            severity="info",
            evidence="No COEP header (needed for crossOriginIsolated features).",
            remediation="Consider: Cross-Origin-Embedder-Policy: require-corp "
                        "(test carefully — it can break third-party embeds).",
            reference=REF_HEADERS,
        ))
    corp = h.get("cross-origin-resource-policy")
    record("cross-origin-resource-policy", corp)
    if not corp:
        findings.append(Finding(
            module="headers",
            title="Cross-Origin-Resource-Policy header missing",
            severity="info",
            evidence="No CORP header in response.",
            remediation="Add: Cross-Origin-Resource-Policy: same-origin "
                        "(or same-site where cross-origin embedding is intended).",
            reference=REF_HEADERS,
        ))

    # ------------------------------------------------------ Permissions-Policy
    permissions = h.get("permissions-policy") or h.get("feature-policy")
    record("permissions-policy", permissions)
    if not permissions:
        findings.append(Finding(
            module="headers",
            title="Permissions-Policy header missing",
            severity="info",
            evidence="No Permissions-Policy header; powerful browser features "
                     "remain enabled by default.",
            remediation="Add e.g.: Permissions-Policy: geolocation=(), "
                        "microphone=(), camera=(), payment=()",
            reference=REF_HEADERS,
        ))

    # ------------------------------------------------------------ Cache rules
    cache_control = (h.get("cache-control") or "").lower()
    record("cache-control", h.get("cache-control"))
    if has_cookies:
        if not cache_control or not any(
            token in cache_control for token in ("no-store", "private", "no-cache")
        ):
            findings.append(Finding(
                module="headers",
                title="Response sets cookies but is cacheable",
                severity="medium",
                evidence=f"Set-Cookie present; Cache-Control: "
                         f"{h.get('cache-control', '(absent)')[:80]}",
                remediation="Serve session-setting responses with: "
                            "Cache-Control: no-store, private",
                reference=REF_HEADERS,
            ))
            deduct(5)

    score = max(0, min(100, score))
    return HeaderResult(
        score=score,
        grade=grade_for_score(score),
        findings=findings,
        details=details,
    )
