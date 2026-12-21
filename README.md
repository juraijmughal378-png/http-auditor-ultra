<h1 align="center">HTTP AUDITOR ULTRA</h1>

<p align="center"><b>Evidence-first HTTP security auditing.</b><br>
Presence checks are cheap. Findings need evidence and a fix.</p>

<p align="center">
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-red"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11+-3776AB">
  <img alt="Version" src="https://img.shields.io/badge/Version-5.3.0-orange">
  <img alt="Tests" src="https://img.shields.io/badge/Tests-114%20passed-brightgreen">
  <a href="https://doi.org/10.5281/zenodo.24779166"><img alt="DOI" src="https://zenodo.org/badge/DOI/10.5281/zenodo.24779166.svg"></a>
  <a href="https://github.com/juraijmughal378-png/http-auditor-ultra/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/juraijmughal378-png/http-auditor-ultra?style=flat&color=yellow"></a>
</p>

```text
$ http-auditor-ultra https://example.com

  score   <0-100>  [████░░░░░░]  grade <A-F>
  HIGH    <finding>  →  evidence + remediation
  MEDIUM  <finding>  →  evidence + remediation
```

> **Status:** v5.3.0 on `master`, 114 tests passing. PyPI is still v4.0.0 — install from source for v5.3.0.

## Why

Another header checker? This one parses the CSP directive by directive,
probes CORS with hostile origins, calibrates against the target's own
soft-404 behaviour before discovering paths, and labels every CVE match
*version-inferred* — because banners lie.

**The scanner proposes. The evidence disposes.**

## Features

- **Headers** — 0–100 score + grade; deep CSP, HSTS, XCTO, clickjacking,
  Referrer-Policy, COOP/COEP/CORP, Permissions-Policy, cache rules
- **Cookies** — Secure/HttpOnly/SameSite, prefix violations, lifetimes
- **CORS** *(opt-in)* — hostile-Origin probes: evil / `null` / lookalike
- **TLS** — version/cipher, weak protocols, certificate assessment
- **DNS & email** — SPF, DMARC, DKIM, CAA, MTA-STS, TLS-RPT
- **Well-known** — security.txt, robots.txt, sitemap, SRI, mixed content
- **Fingerprint** — 60+ WAF signatures, tech stack with versions
- **Discovery** *(opt-in)* — ports, subdomains, soft-404-calibrated paths
- **CVE** *(opt-in)* — OSV.dev matching + CISA KEV flags, version-inferred
- **Reports** — JSON, CSV, dark HTML dashboard, SARIF 2.1.0, scan diffing

## Quickstart

```bash
git clone https://github.com/juraijmughal378-png/http-auditor-ultra.git
cd http-auditor-ultra
pip install -e .          # Python 3.11+

http-auditor-ultra https://example.com
```

No arguments → interactive menu. Reports and active modules:

```bash
http-auditor-ultra https://example.com \
  --json report.json --html report.html --sarif report.sarif

http-auditor-ultra example.com --cors --cve --scan-ports \
  --subdomains --discover-paths --json full-report.json
```

CI gate — fail the build on high-severity findings:

```bash
http-auditor-ultra https://staging.example.com \
  --sarif results.sarif --fail-on high
# exit 0 = clean · 1 = findings · 2 = error
```

## Scoring

Earned, not ticked. CSP is scored directive-by-directive:
`unsafe-inline` −20, `unsafe-eval` −10, Report-Only counts as missing,
nonces and `strict-dynamic` are credited. SPF is checked against the
RFC 7208 10-lookup limit, DMARC on policy strength, security.txt
against RFC 9116. CVE matches stay labelled *version-inferred* —
a banner version is a lead, not proof.

## Guardrails

- **Authorised targets only** — written permission before scanning.
- **Active modules are opt-in** — CORS, ports and paths send probes.
- **Honest identity** — clear User-Agent, 429/`Retry-After` backoff,
  configurable rate limiting.

## Author

**Juraij Sadaqat** — Web Application Penetration Tester | CEH
[GitHub](https://github.com/juraijmughal378-png) ·
[Portfolio](https://juraijmughal378-png.github.io/juraij-cyber-portfolio/)

## Licence

MIT — see [LICENSE](LICENSE).
