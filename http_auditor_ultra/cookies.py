"""Set-Cookie deep-dive: flags, prefix rules, lifetime and scope."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from http_auditor_ultra.utils import Finding

REF_COOKIES = "https://owasp.org/www-project-cheat-sheets/cheatsheets/Session_Management_Cheat_Sheet.html"

_SESSION_NAME_RE = re.compile(
    r"(sess|sid|auth|token|jwt|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid)",
    re.IGNORECASE,
)
_MAX_REASONABLE_AGE = 400 * 24 * 3600  # 400 days, the browser cap


@dataclass
class CookieInfo:
    name: str
    value_preview: str
    secure: bool = False
    httponly: bool = False
    samesite: str | None = None
    domain: str | None = None
    path: str | None = None
    max_age: int | None = None
    expires: str | None = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "value_preview": self.value_preview,
            "secure": self.secure,
            "httponly": self.httponly,
            "samesite": self.samesite,
            "domain": self.domain,
            "path": self.path,
            "max_age": self.max_age,
            "expires": self.expires,
        }


@dataclass
class CookieResult:
    cookies: list[CookieInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def parse_set_cookie(raw: str) -> CookieInfo | None:
    """Parse one Set-Cookie header value (tolerant, attribute-based)."""
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    info = CookieInfo(name=name.strip(), value_preview=value.strip()[:12] + "…")
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if key == "secure":
            info.secure = True
        elif key == "httponly":
            info.httponly = True
        elif key == "samesite":
            info.samesite = val.capitalize() if val else None
        elif key == "domain":
            info.domain = val
        elif key == "path":
            info.path = val
        elif key == "max-age":
            try:
                info.max_age = int(val)
            except ValueError:
                pass
        elif key == "expires":
            info.expires = val
    return info


def analyze_cookies(
    set_cookie_headers: Iterable[str],
    url: str,
) -> CookieResult:
    """Analyse every Set-Cookie header of a response."""
    is_https = url.lower().startswith("https://")
    result = CookieResult()
    for raw in set_cookie_headers:
        info = parse_set_cookie(raw)
        if info is None:
            continue
        result.cookies.append(info)
        name = info.name
        looks_session = bool(_SESSION_NAME_RE.search(name))

        if is_https and not info.secure:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' lacks the Secure flag",
                severity="medium" if looks_session else "low",
                evidence=f"Set-Cookie: {raw[:120]}",
                remediation=f"Set '{name}' with the Secure attribute so it is "
                            "only sent over HTTPS.",
                reference=REF_COOKIES,
            ))
        if not info.httponly:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' lacks the HttpOnly flag",
                severity="medium" if looks_session else "low",
                evidence=f"Set-Cookie: {raw[:120]}",
                remediation=f"Set '{name}' with HttpOnly so JavaScript cannot "
                            "read it (limits XSS session theft).",
                reference=REF_COOKIES,
            ))
        if info.samesite is None:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' has no SameSite attribute",
                severity="low",
                evidence=f"Set-Cookie: {raw[:120]}",
                remediation=f"Set SameSite=Lax (or Strict) on '{name}' for CSRF "
                            "defence in depth.",
                reference=REF_COOKIES,
            ))
        elif info.samesite.lower() == "none" and not info.secure:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' uses SameSite=None without Secure",
                severity="high",
                evidence=f"Set-Cookie: {raw[:120]}",
                remediation="SameSite=None cookies must also carry Secure; "
                            "browsers reject this combination.",
                reference=REF_COOKIES,
            ))

        lowered = name.lower()
        if lowered.startswith("__host-"):
            problems = []
            if not info.secure:
                problems.append("not Secure")
            if info.domain:
                problems.append("sets a Domain attribute")
            if info.path != "/":
                problems.append("Path is not /")
            if problems:
                result.findings.append(Finding(
                    module="cookies",
                    title=f"Cookie '{name}' violates the __Host- prefix rules",
                    severity="medium",
                    evidence=f"__Host- cookie is {', '.join(problems)}: {raw[:120]}",
                    remediation="__Host- cookies must be Secure, Path=/ and "
                                "have no Domain attribute.",
                    reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies",
                ))
        elif lowered.startswith("__secure-") and not info.secure:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' violates the __Secure- prefix rule",
                severity="medium",
                evidence=f"__Secure- cookie without Secure: {raw[:120]}",
                remediation="__Secure- cookies must carry the Secure attribute.",
                reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies",
            ))

        if info.max_age is not None and info.max_age > _MAX_REASONABLE_AGE:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' has an excessive lifetime",
                severity="low",
                evidence=f"Max-Age={info.max_age} seconds "
                         f"(~{info.max_age // 86400} days).",
                remediation="Keep cookie lifetimes as short as the feature "
                            "allows; browsers cap at 400 days.",
                reference=REF_COOKIES,
            ))
        if info.domain:
            result.findings.append(Finding(
                module="cookies",
                title=f"Cookie '{name}' is scoped to a parent domain",
                severity="info",
                evidence=f"Domain={info.domain} — every subdomain can read "
                         "and overwrite this cookie.",
                remediation="Omit Domain for host-only cookies unless subdomain "
                            "sharing is required.",
                reference=REF_COOKIES,
            ))
    return result


def extract_set_cookie_headers(headers: Mapping[str, object]) -> list[str]:
    """Best-effort extraction of all Set-Cookie values from a header mapping.

    Works with httpx ``Headers`` (via ``get_list``) and plain dicts where
    multiple cookies may be comma-joined (splitting is conservative: only on
    ``, <name>=`` boundaries).
    """
    get_list = getattr(headers, "get_list", None)
    if callable(get_list):
        try:
            return list(get_list("set-cookie"))
        except Exception:
            pass
    raw = None
    for key, value in headers.items():  # type: ignore[attr-defined]
        if str(key).lower() == "set-cookie":
            raw = value
            break
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(v) for v in raw]
    text = str(raw)
    parts = re.split(r",\s*(?=[^;,=]+?=)", text)
    return [p for p in parts if "=" in p]
