<h1 align="center">HTTP Auditor Ultra — Evidence-First HTTP Security Auditing</h1>

<p align="center"><b>Deep HTTP security auditing for authorised assessments.</b><br>
Presence checks are cheap. Findings need evidence and a fix.</p>

<p align="center">
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-red"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11+-3776AB">
  <img alt="Version" src="https://img.shields.io/badge/Version-5.3.0-orange">
  <img alt="Tests" src="https://img.shields.io/badge/Tests-114%20passed-brightgreen">
  <a href="https://doi.org/10.5281/zenodo.24779166"><img alt="DOI" src="https://zenodo.org/badge/DOI/10.5281/zenodo.24779166.svg"></a>
  <a href="https://github.com/juraijmughal378-png/http-auditor-ultra/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/juraijmughal378-png/http-auditor-ultra?style=flat&color=yellow"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Quickstart</b></a> ·
  <a href="#what-it-does"><b>What it does</b></a> ·
  <a href="#scoring"><b>Scoring</b></a> ·
  <a href="#guardrails"><b>Guardrails</b></a> ·
  <a href="https://github.com/juraijmughal378-png/http-auditor-ultra/releases"><b>Releases</b></a> ·
  <a href="https://juraijmughal378-png.github.io/juraij-cyber-portfolio/"><b>Author portfolio</b></a>
</p>

> **Project status:** v5.3.0 is the current release on the `master` branch (114 tests passing). v5 was a ground-up rebuild: deep CSP scoring instead of presence checks, active CORS probing with hostile origins, soft-404-calibrated path discovery, CVE matching via OSV.dev with CISA KEV flagging, SARIF output for GitHub Code Scanning, scan diffing, and ZAP-style CI exit codes. v5.1 added the full terminal report, v5.2 the interactive menu, and v5.3 restyled the report output to match the menu. Honest note: the PyPI package is still at v4.0.0 — install from source (below) for v5.3.0 until the PyPI release is updated.

*"Another header checker? Let us guess — it ticks boxes and calls every missing header a finding."*

HTTP Auditor Ultra is built to go deeper. It parses the Content-Security-Policy directive by directive, probes CORS with attacker-controlled origins, calibrates against your target's own soft-404 behaviour before discovering paths, and labels every CVE match *version-inferred* — because distributions backport fixes and banners lie. Every finding carries its evidence and its remediation.

**The scanner proposes. The evidence disposes.**

## Demo

![HTTP Auditor Ultra running](docs/demo.png)

Run it with no arguments for the interactive menu (Full Audit, Quick Audit, CORS, CVE, Deep Scan, multi-target file, About), or pass a target for the full terminal report: score bar and grade, every actionable finding grouped by severity with evidence and fix, and a summary footer.

## Quickstart

Prerequisites: Python 3.11+.

```bash
# From source (v5.3.0)
git clone https://github.com/juraijmughal378-png/http-auditor-ultra.git
cd http-auditor-ultra
pip install -e .

http-auditor-ultra https://example.com
# or
python -m http_auditor_ultra example.com
```

> `pip install http-auditor-ultra` / `pipx install http-auditor-ultra` currently installs the older v4.0.0 from PyPI. Use the source install above for v5.3.0.

Full audit with all reports:

```bash
http-auditor-ultra https://example.com \
  --json report.json --csv report.csv \
  --html report.html --sarif report.sarif
```

Active modules (CORS, CVE, ports, subdomains, paths):

```bash
http-auditor-ultra example.com \
  --cors --cve --scan-ports --subdomains --discover-paths \
  --json full-report.json
```

CI gating — fail the build on high-severity findings:

```bash
http-auditor-ultra https://staging.example.com \
  --sarif results.sarif --fail-on high
# exit 0 = clean · exit 1 = findings at/above threshold · exit 2 = error
```

Diff against last week's scan, multiple targets, and YAML config:

```bash
http-auditor-ultra example.com --json today.json --diff last-week.json
http-auditor-ultra targets.txt --json fleet.json
cat targets.txt | http-auditor-ultra - --json fleet.json
http-auditor-ultra example.com --config audit.yaml
```

```yaml
# audit.yaml
timeout: 30
max_concurrent: 15
rate_limit_delay: 0.2
fail_on: medium
cors_enabled: true
```

Run the test suite (fully offline — respx-mocked HTTP, injected DNS fetchers):

```bash
pip install -e ".[dev]"
pytest -q
# 114 passed
```

## What it does

| Layer | Capability |
|---|---|
| **Security headers** | 0–100 score + letter grade; parsed CSP, HSTS (max-age/preload), XCTO, clickjacking, Referrer-Policy, COOP/COEP/CORP, Permissions-Policy, cache rules — every finding with evidence + remediation |
| **Cookies** | Secure/HttpOnly/SameSite deep-dive, `SameSite=None` without Secure, `__Host-`/`__Secure-` prefix violations, excessive lifetimes, parent-domain scoping |
| **CORS** *(opt-in, active)* | Hostile-Origin probes (evil / `null` / lookalike) + preflight, reflection & credential pairing |
| **TLS** | Negotiated version/cipher, weak-protocol acceptance (TLS 1.0/1.1), certificate expiry/SANs/key/signature assessment, post-quantum group signal where exposed |
| **DNS & email** | A/AAAA, CAA, SPF (recursive lookup count, `+all`/`~all` analysis), DMARC policy strength, DKIM selector probe, MTA-STS, TLS-RPT, HTTP/3 advertisement |
| **Well-known files** | security.txt validation (Contact + Expires), robots.txt disclosure review, sitemap, mixed content, missing SRI |
| **Fingerprinting** | 60+ WAF signatures, tech stack with versions (nginx, Apache, PHP, WordPress…), favicon hash, disclosure headers |
| **Discovery** *(opt-in)* | Async TCP port scan, subdomain enumeration (crt.sh + wordlist), soft-404-calibrated path discovery |
| **CVE** *(opt-in)* | OSV.dev matching for fingerprinted versions + CISA KEV flags, deduplicated, labelled version-inferred |
| **Harvester** | OSINT-lite: emails & social links from public homepage HTML |
| **Reports** | JSON (stable schema), CSV, dark HTML dashboard, SARIF 2.1.0 |
| **Diff** | Compare two JSON reports: new findings, resolved findings, score delta |

## Scoring

The header score is earned, not ticked. The CSP is parsed directive-by-directive in the MDN HTTP Observatory tradition: `unsafe-inline` costs −20, `unsafe-eval` −10, a Report-Only policy counts as missing, and nonces / `strict-dynamic` are credited. SPF records are checked against RFC 7208's 10-lookup limit with recursive counting, DMARC is judged on policy strength, and security.txt is validated against RFC 9116 (Contact + Expires). CVE matches are deduplicated by canonical CVE id and always labelled *version-inferred* — a banner version is a lead, not proof of vulnerability.

## Architecture

```
http_auditor_ultra/
├── __main__.py       # entry point
├── cli.py            # argument parsing + orchestration + exit codes
├── menu.py           # interactive menu mode (v5.2)
├── client.py         # async httpx client (HTTP/2, retries, 429 backoff)
├── headers.py        # deep header/CSP scoring engine
├── cookies.py        # Set-Cookie deep-dive
├── cors.py           # active CORS probing
├── tls_auditor.py    # TLS & certificate audit
├── dns_analyzer.py   # DNS + SPF/DMARC/DKIM/CAA/MTA-STS, HTTP/3 discovery
├── webchecks.py      # security.txt, robots/sitemap, mixed content, SRI
├── fingerprint.py    # WAF signatures + tech/version fingerprinting
├── scanner.py        # ports, subdomains, soft-404 path discovery
├── cve.py            # OSV.dev + CISA KEV matching
├── harvester.py      # OSINT-lite email/social extraction
├── reporter.py       # JSON / CSV / HTML / SARIF
├── diff.py           # report diffing
├── config.py         # YAML config + overrides
└── data/             # subdomain & path wordlists
```

The client identifies itself (`User-Agent: HTTP-Auditor-Ultra/5.0 (+authorized-audit)`), honours `Retry-After`/429 backoff, supports HTTP/2, and can be rate-limited with `rate_limit_delay`. Standard `HTTP(S)_PROXY` environment variables are honoured, including CONNECT tunnelling for the TLS audit.

## Guardrails

- **Authorised targets only.** Always obtain written permission before scanning any target.
- **Active modules are opt-in.** `--cors`, `--discover-paths` and port scanning send probe traffic — use them only on systems you own or are authorised to test.
- **Version-inferred means unproven.** CVE matches come from fingerprinted versions; confirm before reporting.
- **The tool identifies itself.** Honest User-Agent, 429/`Retry-After` backoff, configurable rate limiting.

> This tool is intended **only for authorised security assessments**. The authors are not responsible for misuse.

## Roadmap

- Publish v5.3.0 to PyPI (currently v4.0.0 there)
- Continued check coverage in the v5 line — see [Releases](https://github.com/juraijmughal378-png/http-auditor-ultra/releases)

## Command line

```
target                  URL/domain, file of targets, or '-' (stdin)

--timeout N             Request timeout seconds (default 30)
--max-concurrent N      Concurrency (default 10)
--no-verify-ssl         Skip certificate verification for requests
--no-tls                Disable the TLS audit
--no-fingerprint        Disable WAF/tech fingerprinting
--cors                  ACTIVE CORS probing with hostile origins
--cve                   CVE matching via OSV.dev + CISA KEV
--scan-ports            TCP port scan (common web ports)
--custom-ports 80,443   Custom port list
--subdomains            Subdomain enumeration (CT logs + wordlist)
--discover-paths        Path discovery with soft-404 calibration
-j/--json FILE          JSON report
--csv FILE              CSV report
--html FILE             HTML dashboard
--sarif FILE            SARIF 2.1.0 report (GitHub Code Scanning)
--diff OLD.json         Diff against a previous JSON report
--fail-on SEVERITY      critical|high|medium|low|info (default high)
--config FILE           YAML config
--log-level LEVEL       DEBUG/INFO/WARNING/ERROR
```

## Author

**Juraij Sadaqat** — Web Application Penetration Tester | CEH
GitHub: [juraijmughal378-png](https://github.com/juraijmughal378-png) · Portfolio: [juraij-cyber-portfolio](https://juraijmughal378-png.github.io/juraij-cyber-portfolio/)

## Licence

MIT — see [LICENSE](LICENSE) for details.
