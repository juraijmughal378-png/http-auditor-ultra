"""CVE matching for fingerprinted product versions.

Data sources: OSV.dev (version-range queries) + the CISA Known Exploited
Vulnerabilities catalogue (fetched once per run, cached in memory, failures
ignored). NVD alone is no longer a complete source — NIST curtailed its
enrichment in April 2026 — so findings here are prioritised by KEV
membership and CVSS, and every one is labelled **version-inferred**: banners
can be wrong and distributions backport fixes without changing versions.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

import httpx

from http_auditor_ultra.client import USER_AGENT, default_verify_context, env_proxy_url
from http_auditor_ultra.utils import Finding, TechMatch

logger = logging.getLogger(__name__)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Fingerprint product name -> OSV package name (None = no useful OSV data).
OSV_NAMES: dict[str, str | None] = {
    "nginx": "nginx",
    "Apache httpd": "apache",
    "PHP": "php",
    "OpenSSL": "openssl",
    "WordPress": "wordpress",
    "Drupal": "drupal",
    "Joomla": "joomla",
    "Tomcat": "tomcat",
    "LiteSpeed": None,
    "Microsoft IIS": None,
}

_kev_cache: set[str] | None = None

# --------------------------------------------------------------- CVSS v3.1 --
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def cvss31_base_score(vector: str) -> float | None:
    """Compute the CVSS v3.1 base score from a vector string."""
    metrics = dict(
        part.split(":") for part in vector.split("/") if ":" in part
    )
    try:
        scope_changed = metrics["S"] == "C"
        iss = 1 - ((1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]])
                   * (1 - _CIA[metrics["A"]]))
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = (_PR_C if scope_changed else _PR_U)[metrics["PR"]]
        exploitability = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr \
            * _UI[metrics["UI"]]
        if impact <= 0:
            return 0.0
        if scope_changed:
            score = min(1.08 * (impact + exploitability), 10)
        else:
            score = min(impact + exploitability, 10)
        return round(score * 10) / 10
    except (KeyError, ValueError):
        return None


def severity_for_score(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


async def _kev_ids(http: httpx.AsyncClient) -> set[str]:
    """Fetch (once) and cache the CISA KEV CVE-id set; empty on failure."""
    global _kev_cache
    if _kev_cache is not None:
        return _kev_cache
    ids: set[str] = set()
    try:
        response = await http.get(KEV_URL)
        if response.status_code == 200:
            for entry in response.json().get("vulnerabilities", []):
                cve_id = entry.get("cveID")
                if cve_id:
                    ids.add(cve_id.upper())
    except Exception as exc:
        logger.warning("CISA KEV fetch failed (continuing without it): %s", exc)
    _kev_cache = ids
    return ids


def _osv_score(vuln: dict) -> float | None:
    for item in vuln.get("severity", []) or []:
        if str(item.get("type", "")).startswith("CVSS"):
            score = cvss31_base_score(str(item.get("score", "")))
            if score is not None:
                return score
    return None


@dataclass
class CveResult:
    findings: list[Finding] = field(default_factory=list)
    details: dict = field(default_factory=dict)


async def check_cves(technologies: list[TechMatch],
                     timeout: float = 20.0) -> CveResult:
    """Query OSV for every fingerprinted product that carries a version."""
    result = CveResult()
    targets = [
        tech for tech in technologies
        if tech.version and OSV_NAMES.get(tech.name)
    ]
    result.details["queried"] = [
        f"{t.name} {t.version}" for t in targets
    ]
    if not targets:
        return result

    async with httpx.AsyncClient(
        timeout=timeout, headers={"User-Agent": USER_AGENT},
        trust_env=False, proxy=env_proxy_url(), verify=default_verify_context(),
    ) as http:
        kev = await _kev_ids(http)
        result.details["kev_loaded"] = bool(kev)
        for tech in targets:
            osv_name = OSV_NAMES[tech.name]
            try:
                response = await http.post(OSV_QUERY_URL, json={
                    "package": {"name": osv_name},
                    "version": tech.version,
                })
                if response.status_code != 200:
                    logger.warning("OSV query for %s returned %s",
                                   osv_name, response.status_code)
                    continue
                vulns = response.json().get("vulns", [])
            except Exception as exc:
                logger.warning("OSV query failed for %s: %s", osv_name, exc)
                continue

            # OSV name-only queries return the same CVE once per distro
            # advisory (ALPINE-…, DEBIAN-…, …). Collapse them by canonical
            # CVE id, preferring the canonical record, or the report becomes
            # the false-positive flood the community complains about.
            grouped: dict[str, tuple[float, dict, bool]] = {}
            cve_re = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
            for vuln in vulns:
                ids = [str(vuln.get("id", ""))]
                ids.extend(str(a) for a in vuln.get("aliases", []) or [])
                canonical = ids[0]
                for candidate in ids:
                    match = cve_re.search(candidate)
                    if match:
                        canonical = match.group(0).upper()
                        break
                in_kev = any(
                    (cve_re.search(i).group(0).upper() if cve_re.search(i) else i.upper())
                    in kev for i in ids
                )
                score = _osv_score(vuln) or 0.0
                if in_kev:
                    score = max(score, 8.0)
                existing = grouped.get(canonical)
                is_canonical_record = ids[0].upper() == canonical
                if existing is None or score > existing[0] \
                        or (is_canonical_record and existing[1].get("id") != canonical):
                    grouped[canonical] = (score, vuln, in_kev)
            scored = sorted(grouped.values(), key=lambda item: item[0],
                            reverse=True)

            for score, vuln, in_kev in scored[:15]:
                vuln_id = str(vuln.get("id", "unknown"))
                all_ids = [vuln_id] + [str(a) for a in vuln.get("aliases", []) or []]
                label = vuln_id
                for candidate in all_ids:
                    match = re.search(r"CVE-\d{4}-\d{4,}", candidate, re.IGNORECASE)
                    if match:
                        label = match.group(0).upper()
                        break
                summary = str(vuln.get("summary") or vuln.get("details") or "")[:200]
                result.findings.append(Finding(
                    module="cve",
                    title=f"{label} may affect {tech.name} {tech.version}"
                          + (" [CISA KEV — known exploited]" if in_kev else ""),
                    severity=severity_for_score(score if score else None),
                    evidence=(
                        f"Version-inferred match from the {tech.source} banner "
                        f"({tech.name} {tech.version}); CVSS ~{score or 'n/a'}. "
                        f"{summary} NOTE: version-inferred — may be backported "
                        "by the OS distribution; verify before acting."
                    ),
                    remediation=f"Confirm the installed {tech.name} build and "
                                "upgrade/patch if the CVE genuinely applies.",
                    confidence="low" if tech.confidence != "high" else "medium",
                    reference=f"https://osv.dev/vulnerability/{vuln_id}",
                ))
            result.details[f"cve_count::{tech.name}"] = len(scored)
            result.details[f"cve_raw_matches::{tech.name}"] = len(vulns)
    return result
