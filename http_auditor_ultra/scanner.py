"""Network discovery: TCP port scan, subdomain enumeration (Certificate
Transparency + wordlist), and path discovery with soft-404 calibration.

Soft-404 calibration is the anti-false-positive core: before probing real
paths we request random non-existent ones and learn the site's "not found"
baseline (status, length, body hash). A probed path only counts as real when
it differs materially from that baseline.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from dataclasses import dataclass, field

import httpx

from http_auditor_ultra.client import (
    AuditClient,
    USER_AGENT,
    default_verify_context,
    env_proxy_url,
)
from http_auditor_ultra.config import DEFAULT_PORTS
from http_auditor_ultra.utils import Finding, body_digest, load_wordlist

logger = logging.getLogger(__name__)

_INTERESTING_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403}
_SENSITIVE_PATHS = {
    ".env", ".git/config", ".git/head", ".git/logs/head", "config.php",
    "wp-config.php", "phpinfo.php", "info.php", ".svn/entries", "backup.zip",
    "db.sql", "dump.sql", "server-status", "actuator", ".aws/credentials",
    "settings.py", "web.config", "config.json",
}


@dataclass
class Baseline:
    """What a non-existent path looks like on this host."""

    status: int
    length: int
    digest: str


def path_is_real(baselines: list[Baseline], status: int, length: int,
                 digest: str) -> bool:
    """Decide whether a probed path is genuinely different from the 404 page.

    Pure function — the calibration logic is unit-tested offline.
    """
    if status not in _INTERESTING_STATUSES:
        return False
    for base in baselines:
        if status == base.status:
            if digest == base.digest:
                return False
            if base.length > 0 and abs(length - base.length) / max(base.length, 1) < 0.05:
                return False
    return True


async def calibrate_soft404(client: AuditClient, base_url: str) -> list[Baseline]:
    """Fetch two random non-existent paths and record their shape."""
    baselines: list[Baseline] = []
    base = base_url.rstrip("/") + "/"
    for _ in range(2):
        probe = base + "hau-not-found-" + secrets.token_hex(8)
        response = await client.get(probe)
        if response is not None:
            baselines.append(Baseline(
                status=response.status_code,
                length=len(response.content),
                digest=body_digest(response.text),
            ))
    return baselines


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


async def scan_ports(host: str, ports: list[int] | None = None,
                     timeout: float = 3.0, concurrency: int = 50) -> ScanResult:
    """Async TCP connect scan of common web ports."""
    result = ScanResult()
    targets = ports or DEFAULT_PORTS
    semaphore = asyncio.Semaphore(concurrency)
    open_ports: list[int] = []

    async def probe(port: int) -> None:
        async with semaphore:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=timeout
                )
                open_ports.append(port)
                writer.close()
            except (OSError, asyncio.TimeoutError):
                pass

    await asyncio.gather(*(probe(p) for p in targets))
    open_ports.sort()
    result.details["open_ports"] = open_ports
    for port in open_ports:
        if port not in (80, 443):
            result.findings.append(Finding(
                module="scanner", title=f"Additional open port: {port}",
                severity="info",
                evidence=f"TCP connect to {host}:{port} succeeded.",
                remediation="Confirm this service is intended to be public; "
                            "restrict management ports by firewall/allow-list.",
                confidence="high",
            ))
    return result


async def enumerate_subdomains(domain: str, wordlist_file: str | None = None,
                               use_ct: bool = True,
                               concurrency: int = 30) -> ScanResult:
    """Subdomain enumeration via crt.sh plus wordlist DNS brute-force."""
    result = ScanResult()
    found: set[str] = set()

    if use_ct:
        try:
            async with httpx.AsyncClient(
                timeout=20.0, headers={"User-Agent": USER_AGENT},
                trust_env=False, proxy=env_proxy_url(),
                verify=default_verify_context(),
            ) as http:
                response = await http.get(
                    f"https://crt.sh/?q=%25.{domain}&output=json"
                )
                if response.status_code == 200:
                    for entry in response.json():
                        for name in str(entry.get("name_value", "")).splitlines():
                            name = name.strip().lower().lstrip("*.")
                            if name.endswith(domain) and name != domain:
                                found.add(name)
        except Exception as exc:
            logger.warning("crt.sh lookup failed for %s: %s", domain, exc)

    words = load_wordlist(wordlist_file or "subdomains.txt")
    semaphore = asyncio.Semaphore(concurrency)

    async def resolves(name: str) -> bool:
        async with semaphore:
            try:
                await asyncio.wait_for(
                    asyncio.get_event_loop().getaddrinfo(name, None), timeout=5.0
                )
                return True
            except (OSError, asyncio.TimeoutError):
                return False

    # Wildcard-DNS guard: if a random non-existent name resolves, the zone
    # answers everything and wordlist hits are meaningless on their own.
    wildcard = await resolves(f"hau-wildcard-{secrets.token_hex(6)}.{domain}")
    result.details["wildcard_dns"] = wildcard

    hits = await asyncio.gather(
        *(resolves(f"{w}.{domain}") for w in words)
    )
    brute_forced = {f"{w}.{domain}" for w, ok in zip(words, hits) if ok}
    if wildcard:
        result.findings.append(Finding(
            module="scanner",
            title="Wildcard DNS detected — brute-force results unreliable",
            severity="info",
            evidence=f"A random non-existent subdomain of {domain} resolves; "
                     f"{len(brute_forced)} wordlist name(s) also resolve but "
                     "cannot be distinguished from the wildcard.",
            remediation="Treat wordlist-only subdomains as unconfirmed where "
                        "wildcard DNS is in use.",
            confidence="high",
        ))
        result.details["brute_force_candidates"] = sorted(brute_forced)
    else:
        found |= brute_forced
    result.details["subdomains"] = sorted(found)
    if found:
        result.findings.append(Finding(
            module="scanner",
            title=f"{len(found)} subdomain(s) discovered",
            severity="info",
            evidence=", ".join(sorted(found)[:15])
                     + ("…" if len(found) > 15 else ""),
            remediation="Review discovered subdomains for forgotten/staging "
                        "services and dangling DNS records.",
            confidence="medium",
        ))
    return result


async def discover_paths(client: AuditClient, base_url: str,
                         wordlist_file: str | None = None) -> ScanResult:
    """Wordlist path discovery with soft-404 calibration."""
    result = ScanResult()
    baselines = await calibrate_soft404(client, base_url)
    result.details["soft404_baselines"] = [
        {"status": b.status, "length": b.length, "digest": b.digest}
        for b in baselines
    ]
    words = load_wordlist(wordlist_file or "paths.txt")
    base = base_url.rstrip("/") + "/"
    discovered: list[dict] = []

    async def probe(word: str) -> None:
        response = await client.get(base + word)
        if response is None:
            return
        length = len(response.content)
        digest = body_digest(response.text)
        if path_is_real(baselines, response.status_code, length, digest):
            discovered.append({
                "path": word,
                "status": response.status_code,
                "length": length,
            })

    await asyncio.gather(*(probe(w) for w in words))
    discovered.sort(key=lambda d: d["path"])
    result.details["discovered_paths"] = discovered

    for item in discovered:
        lowered = item["path"].lower()
        if lowered in _SENSITIVE_PATHS and item["status"] == 200:
            result.findings.append(Finding(
                module="scanner",
                title=f"Sensitive path exposed: /{item['path']}",
                severity="medium",
                evidence=f"GET /{item['path']} returned 200 with "
                         f"{item['length']} bytes (differs from the soft-404 "
                         "baseline).",
                remediation="Remove the file from the web root or block access "
                            "at the server/WAF level.",
                confidence="high",
            ))
        elif item["status"] == 403:
            result.findings.append(Finding(
                module="scanner",
                title=f"Path exists but is forbidden: /{item['path']}",
                severity="info",
                evidence=f"GET /{item['path']} returned 403.",
                remediation="Confirm the access control is intentional.",
                confidence="high",
            ))
    if discovered:
        result.findings.append(Finding(
            module="scanner",
            title=f"{len(discovered)} path(s) discovered (soft-404 filtered)",
            severity="info",
            evidence=", ".join(
                f"/{d['path']} [{d['status']}]" for d in discovered[:15]
            ),
            remediation="Review each discovered path for unintended exposure.",
            confidence="high",
        ))
    return result
