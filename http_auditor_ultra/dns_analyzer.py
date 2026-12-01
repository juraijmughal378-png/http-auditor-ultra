"""DNS & email-security audit.

Covers dual-stack (A/AAAA), CAA, SPF (with recursive DNS-lookup counting),
DMARC policy strength, DKIM selector probing, MTA-STS / TLS-RPT, and the DNS
HTTPS (SVCB) record used — together with the ``Alt-Svc`` header — to decide
whether HTTP/3 is advertised. All lookups use dnspython; failures degrade to
findings, never exceptions.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Callable

import dns.exception
import dns.resolver

from http_auditor_ultra.utils import Finding

logger = logging.getLogger(__name__)

REF_EMAIL = "https://dmarc.org/resources/specification/"

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "mail", "dkim", "s1", "s2", "k1"]
_SPF_LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists", "redirect"}


@dataclass
class DnsResult:
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def _make_resolver(timeout: float = 5.0) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    return resolver


def _txt_records(name: str, resolver: dns.resolver.Resolver) -> list[str]:
    try:
        answers = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
        return []
    records: list[str] = []
    for rdata in answers:
        records.append(b"".join(rdata.strings).decode("utf-8", "replace")
                       if rdata.strings else rdata.to_text().strip('"'))
    return records


def parse_spf(record: str) -> dict:
    """Split an SPF record into its mechanisms and terminal ``all`` qualifier."""
    terms = record.split()
    mechanisms: list[str] = []
    all_qualifier: str | None = None
    for term in terms:
        base = term.lower()
        if base in ("all", "+all", "-all", "~all", "?all"):
            all_qualifier = base if base.startswith(("+", "-", "~", "?")) else "+all"
            mechanisms.append("all")
        else:
            mechanisms.append(base.split("=")[0].split(":")[0].split("/")[0])
    return {"mechanisms": mechanisms, "all_qualifier": all_qualifier, "raw": record}


def count_spf_lookups(record: str, fetch_txt: Callable[[str], list[str]],
                      _depth: int = 0, _seen: frozenset = frozenset()) -> int:
    """Count DNS lookups an SPF record triggers (RFC 7208 limit is 10).

    ``fetch_txt`` is injected so the recursion is unit-testable offline.
    """
    if _depth > 10:
        return 0
    total = 0
    for term in record.split():
        lowered = term.lower()
        mech = lowered.split(":")[0].split("=")[0].split("/")[0].lstrip("+-~?")
        if mech in _SPF_LOOKUP_MECHANISMS:
            total += 1
            target = None
            if mech == "include" and ":" in lowered:
                target = lowered.split(":", 1)[1].split("/")[0]
            elif mech == "redirect" and "=" in lowered:
                target = lowered.split("=", 1)[1]
            if target and target not in _seen:
                for sub in fetch_txt(target):
                    if sub.lower().startswith("v=spf1"):
                        total += count_spf_lookups(
                            sub, fetch_txt, _depth + 1, _seen | {target}
                        )
                        break
    return total


def _parse_dmarc(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    return tags


def _https_record_alpn(domain: str, resolver: dns.resolver.Resolver) -> list[str]:
    """ALPN ids from the DNS HTTPS (SVCB, type 65) record, if present."""
    try:
        answers = resolver.resolve(domain, "HTTPS")
    except Exception:
        return []
    alpns: list[str] = []
    for rdata in answers:
        try:
            params = getattr(rdata, "params", {}) or {}
            for key, value in params.items():
                if str(key).lower().endswith("alpn") or "alpn" in str(key).lower():
                    values = value if isinstance(value, (list, tuple)) else [value]
                    for item in values:
                        alpns.append(
                            item.decode() if isinstance(item, bytes) else str(item)
                        )
        except Exception:
            continue
        if not alpns:
            match = re.search(r'alpn="([^"]+)"', rdata.to_text())
            if match:
                alpns.extend(match.group(1).split(","))
    return alpns


def analyze_dns_sync(domain: str, alt_svc: str | None = None,
                     timeout: float = 5.0) -> DnsResult:
    """Blocking DNS audit (call via ``asyncio.to_thread``)."""
    resolver = _make_resolver(timeout)
    result = DnsResult()
    details = result.details
    findings = result.findings

    def resolve(name: str, rdtype: str) -> list[str]:
        try:
            answers = resolver.resolve(name, rdtype)
            return [rdata.to_text() for rdata in answers]
        except Exception:
            return []

    details["a"] = resolve(domain, "A")
    details["aaaa"] = resolve(domain, "AAAA")
    details["mx"] = resolve(domain, "MX")
    details["caa"] = resolve(domain, "CAA")
    if not details["aaaa"]:
        findings.append(Finding(
            module="dns", title="No IPv6 (AAAA) record",
            severity="info",
            evidence=f"{domain} resolves over IPv4 only.",
            remediation="Publish AAAA records if the service is reachable over IPv6.",
        ))
    if not details["caa"]:
        findings.append(Finding(
            module="dns", title="No CAA record",
            severity="info",
            evidence="Any CA may issue certificates for this domain.",
            remediation="Add a CAA record naming the CA(s) allowed to issue "
                        "for the domain, e.g. `0 issue \"letsencrypt.org\"`.",
            reference="https://datatracker.ietf.org/doc/html/rfc8659",
        ))

    # ------------------------------------------------------------------- SPF
    txt = _txt_records(domain, resolver)
    spf_records = [t for t in txt if t.lower().startswith("v=spf1")]
    details["spf"] = spf_records
    fetch = lambda name: _txt_records(name, resolver)  # noqa: E731
    if len(spf_records) > 1:
        findings.append(Finding(
            module="dns", title="Multiple SPF records published",
            severity="high",
            evidence=f"{len(spf_records)} v=spf1 records — receivers must treat "
                     "SPF as PermError.",
            remediation="Merge everything into a single v=spf1 TXT record.",
            reference=REF_EMAIL,
        ))
    elif not spf_records:
        findings.append(Finding(
            module="dns", title="No SPF record",
            severity="medium",
            evidence=f"No v=spf1 TXT record at {domain}.",
            remediation="Publish an SPF record listing authorised senders, "
                        "ending in -all.",
            reference=REF_EMAIL,
        ))
    else:
        parsed = parse_spf(spf_records[0])
        lookups = count_spf_lookups(spf_records[0], fetch)
        details["spf_lookups"] = lookups
        if lookups > 10:
            findings.append(Finding(
                module="dns", title="SPF exceeds the 10-lookup limit",
                severity="high",
                evidence=f"SPF evaluation needs ~{lookups} DNS lookups (> 10) — "
                         "receivers return PermError.",
                remediation="Flatten includes or remove unused senders.",
                reference="https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4",
            ))
        qualifier = parsed["all_qualifier"]
        if qualifier == "+all":
            findings.append(Finding(
                module="dns", title="SPF ends in +all (anyone may send)",
                severity="high",
                evidence=spf_records[0][:140],
                remediation="End the record with -all (or ~all while testing).",
                reference=REF_EMAIL,
            ))
        elif qualifier == "?all":
            findings.append(Finding(
                module="dns", title="SPF ends in ?all (neutral — no protection)",
                severity="medium",
                evidence=spf_records[0][:140],
                remediation="Move to ~all, then -all once sending sources are known.",
                reference=REF_EMAIL,
            ))
        elif qualifier == "~all":
            findings.append(Finding(
                module="dns", title="SPF ends in ~all (softfail only)",
                severity="low",
                evidence=spf_records[0][:140],
                remediation="Tighten to -all when confident all senders are listed.",
                reference=REF_EMAIL,
            ))
        if "ptr" in parsed["mechanisms"]:
            findings.append(Finding(
                module="dns", title="SPF uses the deprecated ptr mechanism",
                severity="low",
                evidence=spf_records[0][:140],
                remediation="Replace ptr with explicit a/mx/include mechanisms.",
                reference=REF_EMAIL,
            ))

    # ----------------------------------------------------------------- DMARC
    dmarc_records = [t for t in _txt_records(f"_dmarc.{domain}", resolver)
                     if t.lower().startswith("v=dmarc1")]
    details["dmarc"] = dmarc_records
    if not dmarc_records:
        findings.append(Finding(
            module="dns", title="No DMARC record",
            severity="medium",
            evidence=f"No v=DMARC1 TXT record at _dmarc.{domain}.",
            remediation="Publish DMARC, starting with p=none + rua reporting, "
                        "then move to p=reject.",
            reference=REF_EMAIL,
        ))
    else:
        tags = _parse_dmarc(dmarc_records[0])
        policy = tags.get("p", "none").lower()
        details["dmarc_policy"] = policy
        if policy == "none":
            findings.append(Finding(
                module="dns", title="DMARC policy is p=none (monitor only)",
                severity="medium",
                evidence=dmarc_records[0][:140],
                remediation="Progress to p=quarantine, then p=reject, once "
                            "reports show legitimate mail is aligned.",
                reference=REF_EMAIL,
            ))
        elif policy == "quarantine":
            findings.append(Finding(
                module="dns", title="DMARC policy is p=quarantine",
                severity="info",
                evidence=dmarc_records[0][:140],
                remediation="Consider p=reject for full spoofing protection.",
                reference=REF_EMAIL,
            ))
        pct = tags.get("pct")
        if pct and pct.isdigit() and int(pct) < 100:
            findings.append(Finding(
                module="dns", title="DMARC applies to only a fraction of mail",
                severity="low",
                evidence=f"pct={pct} in DMARC record.",
                remediation="Raise pct to 100 once enforcement is verified.",
                reference=REF_EMAIL,
            ))
        if "rua" not in tags:
            findings.append(Finding(
                module="dns", title="DMARC has no aggregate-report (rua) address",
                severity="info",
                evidence=dmarc_records[0][:140],
                remediation="Add rua=mailto:dmarc-reports@example.com to "
                            "receive alignment reports.",
                reference=REF_EMAIL,
            ))

    # ------------------------------------------------------------------ DKIM
    found_selectors: list[str] = []
    for selector in DKIM_SELECTORS:
        records = _txt_records(f"{selector}._domainkey.{domain}", resolver)
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in records):
            found_selectors.append(selector)
    details["dkim_selectors_found"] = found_selectors
    if found_selectors:
        findings.append(Finding(
            module="dns", title="DKIM record(s) found",
            severity="info",
            evidence=f"Selectors with DKIM keys: {', '.join(found_selectors)}.",
            remediation="",
        ))
    else:
        findings.append(Finding(
            module="dns", title="No DKIM record found for common selectors",
            severity="info",
            evidence=f"Probed selectors: {', '.join(DKIM_SELECTORS)}. Selector "
                     "guessing is incomplete — DKIM may exist under another "
                     "selector.",
            remediation="Confirm DKIM is enabled with the mail provider; "
                        "publish keys for the selectors actually used.",
            reference=REF_EMAIL,
            confidence="low",
        ))

    # ----------------------------------------------------------- MTA-STS etc.
    details["mta_sts"] = [t for t in _txt_records(f"_mta-sts.{domain}", resolver)
                          if t.lower().startswith("v=stsv1")]
    details["tls_rpt"] = [t for t in _txt_records(f"_smtp._tls.{domain}", resolver)
                          if t.lower().startswith("v=tlsrptv1")]
    if not details["mta_sts"]:
        findings.append(Finding(
            module="dns", title="MTA-STS not published",
            severity="info",
            evidence="No v=STSv1 record at _mta-sts — inbound mail transport "
                     "is not protected against downgrade.",
            remediation="Publish MTA-STS (testing mode first) for the mail domain.",
        ))
    if not details["tls_rpt"]:
        findings.append(Finding(
            module="dns", title="TLS-RPT not published",
            severity="info",
            evidence="No v=TLSRPTv1 record at _smtp._tls.",
            remediation="Add TLS-RPT to receive reports of TLS delivery failures.",
        ))

    # ------------------------------------------------------------- HTTP/3
    https_alpn = _https_record_alpn(domain, resolver)
    details["https_record_alpn"] = https_alpn
    alt_svc_h3 = bool(alt_svc and "h3" in alt_svc.lower())
    http3_advertised = ("h3" in https_alpn) or alt_svc_h3
    details["http3_advertised"] = http3_advertised
    details["alt_svc"] = alt_svc
    if http3_advertised:
        findings.append(Finding(
            module="dns", title="HTTP/3 advertised (not handshake-verified)",
            severity="info",
            evidence=f"Alt-Svc: {alt_svc!r}; DNS HTTPS ALPN: {https_alpn}.",
            remediation="",
            confidence="medium",
        ))
    return result


async def analyze_dns(domain: str, alt_svc: str | None = None,
                      timeout: float = 5.0) -> DnsResult:
    """Async wrapper around :func:`analyze_dns_sync` (never raises)."""
    try:
        return await asyncio.to_thread(analyze_dns_sync, domain, alt_svc, timeout)
    except Exception as exc:
        logger.warning("DNS analysis failed for %s: %s", domain, exc)
        return DnsResult(findings=[Finding(
            module="dns", title="DNS analysis failed",
            severity="info", evidence=f"{type(exc).__name__}: {exc}",
            remediation="", confidence="low",
        )])
