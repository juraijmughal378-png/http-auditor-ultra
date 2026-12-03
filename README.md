# 🛡️ HTTP Auditor Ultra v5.3.0

> Advanced HTTP security auditing framework for **authorised** assessments — deep header/CSP analysis, cookie & CORS probing, TLS and DNS/email-security audits, WAF/tech fingerprinting, CVE matching, and CI-ready reporting.

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-114%20passed-brightgreen?style=flat-square)
![Version](https://img.shields.io/badge/Version-5.3.0-orange?style=flat-square)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24779166.svg)](https://doi.org/10.5281/zenodo.24779166)

---

## ✨ What's new in v5.3.0

- **Report output restyled to match the menu** — boxed target header with the score bar, ruled severity sections ([HIGH]/[MEDIUM]/[LOW]/[INFO]) with counts, and a boxed summary. Same findings, much better face.

## ✨ What's new in v5.2.0

- **Interactive menu mode** — run `http-auditor-ultra` with no arguments and you get the big banner and a numbered menu (Full Audit, Quick Audit, CORS, CVE, Deep Scan, multi-target file, About). Same engine, friendlier face.

## ✨ What's new in v5.1.0

- **Full terminal report** — the CLI now prints the complete audit in the terminal: score bar and grade, every actionable finding grouped by severity with its evidence and fix, and a summary footer. The old one-line output is still available with `--quiet`.

## ✨ What's new in v5.0.0

v5 is a ground-up rebuild against what the security community expects from an auditor in 2026:

- **Deep CSP scoring, not presence checks** — the policy is parsed directive-by-directive (`unsafe-inline` −20, `unsafe-eval` −10, Report-Only counts as missing, nonces/`strict-dynamic` credited), in the MDN HTTP Observatory tradition.
- **Active CORS probing** with hostile origins (attacker origin, `null`, lookalikes) and credential-reflection detection.
- **Soft-404-calibrated path discovery** — the scanner first learns what "not found" looks like on your target, so custom error pages no longer produce phantom findings.
- **CVE matching rebuilt** — OSV.dev version queries + CISA KEV flagging, deduplicated by canonical CVE id, and every match labelled *version-inferred* (distributions backport fixes; banners lie).
- **SARIF output** for GitHub Code Scanning, **scan diffing** (`--diff`), and **ZAP-style exit codes** (`--fail-on`) for CI gating.
- **DNS & email security** — SPF lookup counting (RFC 7208's 10-lookup limit), DMARC strength, DKIM selectors, CAA, MTA-STS/TLS-RPT, and HTTP/3 advertisement via Alt-Svc + DNS HTTPS records.
- **security.txt (RFC 9116) validation**, robots/sitemap review, mixed-content and SRI checks, cookie prefix-rule (`__Host-`/`__Secure-`) enforcement.

---

## 🎬 Demo

![HTTP Auditor Ultra running](docs/demo.png)

---

## 📋 Checks

| Module | What it does |
|--------|--------------|
| 📋 **Security headers** | 0–100 score + letter grade; parsed CSP, HSTS (max-age/preload), XCTO, clickjacking, Referrer-Policy, COOP/COEP/CORP, Permissions-Policy, cache rules — every finding with evidence + remediation |
| 🍪 **Cookies** | Secure/HttpOnly/SameSite deep-dive, `SameSite=None` without Secure, `__Host-`/`__Secure-` prefix violations, excessive lifetimes, parent-domain scoping |
| 🌍 **CORS** *(opt-in, active)* | Hostile-Origin probes (evil / `null` / lookalike) + preflight, reflection & credential pairing |
| 🔒 **TLS** | Negotiated version/cipher, weak-protocol acceptance (TLS 1.0/1.1), certificate expiry/SANs/key/signature assessment, post-quantum group signal where exposed |
| 🌐 **DNS & email** | A/AAAA, CAA, SPF (recursive lookup count, `+all`/`~all` analysis), DMARC policy strength, DKIM selector probe, MTA-STS, TLS-RPT, HTTP/3 advertisement |
| 📄 **Well-known files** | security.txt validation (Contact + Expires), robots.txt disclosure review, sitemap, mixed content, missing SRI |
| 🧱 **Fingerprinting** | 60+ WAF signatures, tech stack with versions (nginx, Apache, PHP, WordPress…), favicon hash, disclosure headers |
| 🔍 **Discovery** *(opt-in)* | Async TCP port scan, subdomain enumeration (crt.sh + wordlist), soft-404-calibrated path discovery |
| 🐛 **CVE** *(opt-in)* | OSV.dev matching for fingerprinted versions + CISA KEV flags, deduplicated, labelled version-inferred |
| ✉️ **Harvester** | OSINT-lite: emails & social links from public homepage HTML |
| 📊 **Reports** | JSON (stable schema), CSV, dark HTML dashboard, **SARIF 2.1.0** |
| 🔀 **Diff** | Compare two JSON reports: new findings, resolved findings, score delta |

---

## ⚙️ Installation

```bash
# Recommended (isolated CLI install)
pipx install http-auditor-ultra

# Or with pip
pip install http-auditor-ultra

# From source
git clone https://github.com/juraijmughal378-png/http-auditor-ultra.git
cd http-auditor-ultra
pip install -e .
```

Requires Python 3.11+.

---

## 🚀 Usage

### Basic audit
```bash
http-auditor-ultra https://example.com
# or
python -m http_auditor_ultra example.com
```

### Full audit with all reports
```bash
http-auditor-ultra https://example.com \
  --json report.json --csv report.csv \
  --html report.html --sarif report.sarif
```

### Active modules (CORS, CVE, ports, subdomains, paths)
```bash
http-auditor-ultra example.com \
  --cors --cve --scan-ports --subdomains --discover-paths \
  --json full-report.json
```

### CI gating — fail the build on high-severity findings
```bash
http-auditor-ultra https://staging.example.com \
  --sarif results.sarif --fail-on high
# exit 0 = clean · exit 1 = findings at/above threshold · exit 2 = error
```

### Diff against last week's scan
```bash
http-auditor-ultra example.com --json today.json --diff last-week.json
```

### Multiple targets
```bash
http-auditor-ultra targets.txt --json fleet.json
cat targets.txt | http-auditor-ultra - --json fleet.json
```

### Config file (YAML)
```yaml
timeout: 30
max_concurrent: 15
rate_limit_delay: 0.2
fail_on: medium
cors_enabled: true
```
```bash
http-auditor-ultra example.com --config audit.yaml
```

---

## 🛠️ CLI options (summary)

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

The client identifies itself (`User-Agent: HTTP-Auditor-Ultra/5.0 (+authorized-audit)`), honours `Retry-After`/429 backoff, supports HTTP/2, and can be rate-limited with `rate_limit_delay`. Standard `HTTP(S)_PROXY` environment variables are honoured, including CONNECT tunnelling for the TLS audit.

---

## 🧪 Tests

```bash
pip install -e ".[dev]"
pytest -q
# 114 passed
```

The suite runs fully offline (respx-mocked HTTP, injected DNS fetchers, pure-function coverage of the CSP scorer, cookie rules, SPF counting, soft-404 calibration, CVSS math, diffing, SARIF shape and exit codes).

---

## 📁 Project structure

```
http_auditor_ultra/
├── __main__.py       # entry point
├── cli.py            # argument parsing + orchestration + exit codes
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

---

## ⚠️ Legal disclaimer

> This tool is intended **only for authorised security assessments**. Always obtain written permission before scanning any target. Active modules (`--cors`, `--discover-paths`, port scanning) send probe traffic — use them only on systems you own or are authorised to test. The authors are not responsible for misuse.

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">
  Made with ❤️ by <a href="https://github.com/juraijmughal378-png">juraijmughal378-png</a>
</div>
