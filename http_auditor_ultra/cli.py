"""Command-line interface and audit orchestration for HTTP Auditor Ultra."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from http_auditor_ultra._version import __version__
from http_auditor_ultra.client import AuditClient
from http_auditor_ultra.config import AuditConfig
from http_auditor_ultra.cookies import analyze_cookies, extract_set_cookie_headers
from http_auditor_ultra.cors import check_cors
from http_auditor_ultra.cve import check_cves
from http_auditor_ultra.diff import diff_reports, format_diff, load_report
from http_auditor_ultra.dns_analyzer import analyze_dns
from http_auditor_ultra.fingerprint import detect_technologies, fingerprint
from http_auditor_ultra.harvester import harvest_html
from http_auditor_ultra.headers import analyze_headers
from http_auditor_ultra.logging_config import setup_logging
from http_auditor_ultra.reporter import build_report, format_console, write_csv, write_html, write_json, write_sarif
from http_auditor_ultra.scanner import discover_paths, enumerate_subdomains, scan_ports
from http_auditor_ultra.tls_auditor import audit_tls
from http_auditor_ultra.utils import Finding, host_of, normalize_url, severity_at_or_above
from http_auditor_ultra.webchecks import (
    analyze_homepage_html,
    check_robots_and_sitemap,
    check_security_txt,
)

logger = logging.getLogger(__name__)


async def audit_target(raw_target: str, config: AuditConfig,
                       client: AuditClient) -> dict:
    """Run every enabled module against one target; returns a report entry."""
    url = normalize_url(raw_target)
    host = host_of(url)
    entry: dict = {
        "target": raw_target,
        "url": url,
        "host": host,
        "status_code": None,
        "http_version": None,
        "score": 0,
        "grade": "F",
        "findings": [],
        "modules": {},
    }
    findings: list[Finding] = entry["findings"]

    response = await client.get(url)
    if response is None:
        findings.append(Finding(
            module="core", title="Target unreachable",
            severity="medium",
            evidence=f"No response from {url} after retries.",
            remediation="Check the target is up and reachable.",
            confidence="medium",
        ))
        entry["error"] = "unreachable"
        entry["findings"] = [f.to_dict() for f in findings]
        return entry

    final_url = str(response.url)
    entry["url"] = final_url
    entry["status_code"] = response.status_code
    entry["http_version"] = response.http_version
    entry["redirect_chain"] = [
        {"status": r.status_code, "url": str(r.url)} for r in response.history
    ]
    try:
        body = response.text
    except Exception:
        body = ""

    set_cookies = extract_set_cookie_headers(response.headers)
    headers_result = analyze_headers(
        response.headers, final_url, has_cookies=bool(set_cookies)
    )
    findings.extend(headers_result.findings)
    entry["score"] = headers_result.score
    entry["grade"] = headers_result.grade
    entry["modules"]["headers"] = headers_result.details

    cookie_result = analyze_cookies(set_cookies, final_url)
    findings.extend(cookie_result.findings)
    entry["modules"]["cookies"] = {
        "cookies": [c.to_dict() for c in cookie_result.cookies]
    }

    # Transport: HTTP/2 support + HTTP→HTTPS redirect behaviour.
    transport: dict = {"http_version": response.http_version}
    if response.http_version and "2" in response.http_version:
        findings.append(Finding(
            module="transport", title="HTTP/2 negotiated",
            severity="info",
            evidence=f"Negotiated {response.http_version} via ALPN.",
            remediation="",
        ))
    if final_url.lower().startswith("https://"):
        http_probe = await client.get(
            "http://" + final_url.split("://", 1)[1], follow_redirects=False
        )
        if http_probe is not None:
            location = http_probe.headers.get("location", "")
            if http_probe.status_code in (301, 302, 307, 308) \
                    and location.lower().startswith("https://"):
                transport["http_redirects_to_https"] = True
                findings.append(Finding(
                    module="transport",
                    title="HTTP redirects to HTTPS",
                    severity="info",
                    evidence=f"HTTP request answered {http_probe.status_code} "
                             f"→ {location[:100]}",
                    remediation="Prefer 301/308 for a permanent one-hop redirect.",
                ))
            elif http_probe.status_code == 200:
                transport["http_redirects_to_https"] = False
                findings.append(Finding(
                    module="transport",
                    title="Site serves content over plain HTTP",
                    severity="medium",
                    evidence="The HTTP version of the page returned 200 "
                             "instead of redirecting to HTTPS.",
                    remediation="Redirect all HTTP traffic to HTTPS (one hop, "
                                "same host) and enable HSTS.",
                ))
    entry["modules"]["transport"] = transport

    # Fingerprinting (also feeds CVE matching).
    technologies = []
    if config.fingerprint_enabled:
        fp_result = await fingerprint(
            client, final_url, response.headers, body, set_cookies
        )
        findings.extend(fp_result.findings)
        technologies = fp_result.technologies
        entry["modules"]["fingerprint"] = fp_result.details
    else:
        technologies = detect_technologies(response.headers, body)

    if config.tls_enabled and final_url.lower().startswith("https://"):
        from urllib.parse import urlparse
        port = urlparse(final_url).port or 443
        tls_result = await audit_tls(host, port, timeout=min(config.timeout, 15.0))
        findings.extend(tls_result.findings)
        entry["modules"]["tls"] = tls_result.details

    alt_svc = response.headers.get("alt-svc")
    dns_result = await analyze_dns(host, alt_svc=alt_svc)
    findings.extend(dns_result.findings)
    entry["modules"]["dns"] = dns_result.details

    sec_txt = await check_security_txt(client, final_url)
    findings.extend(sec_txt.findings)
    robots = await check_robots_and_sitemap(client, final_url)
    findings.extend(robots.findings)
    html_checks = analyze_homepage_html(body, final_url)
    findings.extend(html_checks.findings)
    entry["modules"]["webchecks"] = {
        **sec_txt.details, **robots.details, **html_checks.details,
    }

    harvest = harvest_html(body, final_url)
    findings.extend(harvest.findings)
    entry["modules"]["harvester"] = harvest.details

    if config.cors_enabled:
        cors_result = await check_cors(client, final_url)
        findings.extend(cors_result.findings)
        entry["modules"]["cors"] = cors_result.details

    if config.port_scan_enabled:
        ports = await scan_ports(host, config.custom_ports)
        findings.extend(ports.findings)
        entry["modules"]["port_scan"] = ports.details
    if config.subdomain_enum_enabled:
        subs = await enumerate_subdomains(host, config.subdomain_wordlist)
        findings.extend(subs.findings)
        entry["modules"]["subdomains"] = subs.details
    if config.path_discovery_enabled:
        paths = await discover_paths(client, final_url, config.path_wordlist)
        findings.extend(paths.findings)
        entry["modules"]["path_discovery"] = paths.details

    if config.cve_enabled:
        cve_result = await check_cves(technologies)
        findings.extend(cve_result.findings)
        entry["modules"]["cve"] = cve_result.details

    entry["findings"] = [f.to_dict() for f in findings]
    return entry


def compute_exit_code(report: dict, fail_on: str, had_fatal_error: bool) -> int:
    """ZAP-style exit codes: 0 clean, 1 findings ≥ threshold, 2 error."""
    targets = report.get("targets", [])
    if had_fatal_error or not targets:
        return 2
    if all(t.get("error") for t in targets):
        return 2
    for target in targets:
        for finding in target.get("findings", []):
            if severity_at_or_above(finding.get("severity", "info"), fail_on):
                return 1
    return 0


def _load_targets(argument: str) -> list[str]:
    if argument == "-":
        return [line.strip() for line in sys.stdin if line.strip()]
    path = Path(argument)
    if path.is_file():
        return [
            line.strip() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    return [argument]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http-auditor-ultra",
        description="HTTP Auditor Ultra — advanced HTTP security auditing "
                    "for authorised assessments only.",
    )
    parser.add_argument("target", nargs="?", default=None,
                        help="Target URL/domain, a file of URLs, or '-' for "
                             "stdin. Omit it to open the interactive menu.")
    parser.add_argument("--timeout", type=float, default=None)
    parser.add_argument("--max-concurrent", type=int, default=None)
    parser.add_argument("--no-verify-ssl", action="store_true",
                        help="Disable TLS certificate verification for requests")
    parser.add_argument("--no-follow-redirects", action="store_true")

    modules = parser.add_argument_group("modules")
    modules.add_argument("--no-tls", action="store_true", help="Disable the TLS audit")
    modules.add_argument("--no-fingerprint", action="store_true",
                         help="Disable WAF/tech fingerprinting")
    modules.add_argument("--cors", action="store_true",
                         help="Enable ACTIVE CORS probing with hostile origins")
    modules.add_argument("--cve", action="store_true",
                         help="Enable CVE matching (OSV.dev + CISA KEV)")
    modules.add_argument("--subdomains", action="store_true",
                         help="Enable subdomain enumeration (CT logs + wordlist)")
    modules.add_argument("--scan-ports", action="store_true",
                         help="Enable the TCP port scan")
    modules.add_argument("--custom-ports", default=None,
                         help="Comma-separated port list, e.g. 80,443,8080")
    modules.add_argument("--discover-paths", action="store_true",
                         help="Enable soft-404-calibrated path discovery")
    modules.add_argument("--subdomain-wordlist", default=None)
    modules.add_argument("--path-wordlist", default=None)

    outputs = parser.add_argument_group("outputs")
    outputs.add_argument("-j", "--json", dest="json_path", default=None)
    outputs.add_argument("--csv", dest="csv_path", default=None)
    outputs.add_argument("--html", dest="html_path", default=None)
    outputs.add_argument("--sarif", dest="sarif_path", default=None)
    outputs.add_argument("--diff", dest="diff_path", default=None,
                         help="Compare against a previous JSON report")
    outputs.add_argument("--quiet", action="store_true",
                         help="Print only a one-line summary per target "
                              "instead of the full terminal report")

    parser.add_argument("--fail-on", default=None,
                        choices=["critical", "high", "medium", "low", "info"],
                        help="Severity threshold for exit code 1 (default: high)")
    parser.add_argument("--config", dest="config_path", default=None,
                        help="YAML config file")
    parser.add_argument("--log-level", default=None,
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--version", action="version",
                        version=f"HTTP Auditor Ultra {__version__}")
    return parser


async def _run(args: argparse.Namespace) -> int:
    config = AuditConfig()
    if args.config_path:
        config = AuditConfig.from_yaml(args.config_path)
    custom_ports = None
    if args.custom_ports:
        custom_ports = [int(p) for p in args.custom_ports.split(",") if p.strip()]
    config.apply_overrides(
        timeout=args.timeout,
        max_concurrent=args.max_concurrent,
        verify_ssl=False if args.no_verify_ssl else None,
        follow_redirects=False if args.no_follow_redirects else None,
        tls_enabled=False if args.no_tls else None,
        fingerprint_enabled=False if args.no_fingerprint else None,
        cors_enabled=True if args.cors else None,
        cve_enabled=True if args.cve else None,
        subdomain_enum_enabled=True if args.subdomains else None,
        port_scan_enabled=True if args.scan_ports else None,
        path_discovery_enabled=True if args.discover_paths else None,
        custom_ports=custom_ports,
        subdomain_wordlist=args.subdomain_wordlist,
        path_wordlist=args.path_wordlist,
        fail_on=args.fail_on,
        log_level=args.log_level,
    )
    setup_logging(config.log_level)

    if args.target is None:
        from http_auditor_ultra.menu import run_menu
        return await run_menu(audit_target)

    targets = _load_targets(args.target)
    if not targets:
        print("No targets to audit.", file=sys.stderr)
        return 2

    entries: list[dict] = []
    async with AuditClient(config) as client:
        for raw in targets:
            try:
                entry = await audit_target(raw, config, client)
            except ValueError as exc:
                print(f"Skipping invalid target {raw!r}: {exc}", file=sys.stderr)
                continue
            except Exception as exc:  # one bad target must not kill the run
                logger.exception("audit failed for %s", raw)
                entries.append({
                    "target": raw, "url": raw, "host": host_of(raw),
                    "status_code": None, "http_version": None, "score": 0,
                    "grade": "F", "error": str(exc),
                    "findings": [Finding(
                        module="core", title="Audit failed for this target",
                        severity="medium", evidence=f"{type(exc).__name__}: {exc}",
                        remediation="", confidence="low",
                    ).to_dict()],
                    "modules": {},
                })
                continue
            entries.append(entry)
            if args.quiet:
                counts: dict[str, int] = {}
                for finding in entry["findings"]:
                    sev = finding["severity"]
                    counts[sev] = counts.get(sev, 0) + 1
                print(
                    f"{entry['url']}  score {entry['score']}/100 "
                    f"(grade {entry['grade']})  status {entry['status_code']}  "
                    f"findings: "
                    + (", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                       or "none")
                )

    report = build_report(entries)
    if not args.quiet:
        print(format_console(report, color=sys.stdout.isatty()))
    if args.json_path:
        write_json(report, args.json_path)
    if args.csv_path:
        write_csv(report, args.csv_path)
    if args.html_path:
        write_html(report, args.html_path)
    if args.sarif_path:
        write_sarif(report, args.sarif_path)
    if args.diff_path:
        try:
            old_report = load_report(args.diff_path)
            print("\n" + format_diff(diff_reports(old_report, report)))
        except Exception as exc:
            print(f"Could not diff against {args.diff_path}: {exc}",
                  file=sys.stderr)
    return compute_exit_code(report, config.fail_on, had_fatal_error=False)


def main(argv: list[str] | None = None) -> int:
    """Console entry point."""
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 2
