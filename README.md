<p align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:203a43,100:2c5364&height=170&section=header&text=HTTP%20AUDITOR%20ULTRA&fontSize=42&fontColor=00ff9d&animation=fadeIn&fontAlignY=38&desc=Evidence-first%20HTTP%20security%20auditing&descAlignY=58&descColor=ffffff" alt="HTTP Auditor Ultra"></p>

<p align="center"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=18&duration=2600&pause=900&color=00FF9D&center=true&vCenter=true&width=640&lines=Presence+checks+are+cheap.;Findings+need+evidence+and+a+fix.;The+scanner+proposes.+The+evidence+disposes." alt="Typing SVG"></p>

```mermaid
flowchart LR
  A["🌐 Target URL"] --> B["🛡️ Audit modules"] --> C["🎯 Score 0–100"] --> D["📊 Evidence + fix"]
  B -. opt-in .-> E["🔎 Active probes"]
```

| 🏷️ | 🏷️ |
|---|---|
| <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-red?style=for-the-badge&logo=opensourceinitiative&logoColor=white"></a> | <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=FFD43B"> |
| <img alt="Version 5.3.0" src="https://img.shields.io/badge/Version-5.3.0-orange?style=for-the-badge&logo=semanticrelease&logoColor=white"> | <img alt="Tests 114 passed" src="https://img.shields.io/badge/Tests-114%20passed-brightgreen?style=for-the-badge&logo=pytest&logoColor=white"> |
| <a href="https://doi.org/10.5281/zenodo.24779166"><img alt="DOI" src="https://img.shields.io/badge/DOI-10.5281%2Fzenodo.24779166-blue?style=for-the-badge&logo=zenodo&logoColor=white"></a> | <a href="https://github.com/juraijmughal378-png/http-auditor-ultra/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/juraijmughal378-png/http-auditor-ultra?style=for-the-badge&color=yellow&logo=github&logoColor=black"></a> |
| <img alt="SARIF 2.1.0" src="https://img.shields.io/badge/Reports-JSON%20%7C%20HTML%20%7C%20SARIF-purple?style=for-the-badge"> | <img alt="Authorised only" src="https://img.shields.io/badge/Authorised%20targets-ONLY-critical?style=for-the-badge&logo=shield&logoColor=white"> |

<p align="center"><a href="https://github.com/juraijmughal378-png/http-auditor-ultra"><img height="150" src="https://github-readme-stats.vercel.app/api/pin/?username=juraijmughal378-png&repo=http-auditor-ultra&theme=tokyonight&hide_border=true" alt="Repo stats"></a> <img height="150" src="https://github-readme-stats.vercel.app/api/top-langs/?username=juraijmughal378-png&layout=compact&theme=tokyonight&hide_border=true" alt="Top languages"></p>

```ansi
[1;36m$ http-auditor-ultra https://example.com[0m

  [1;32mscore[0m   <0-100>  [████░░░░░░]  grade <A-F>
  [1;31mHIGH[0m    <finding>  →  evidence + remediation
  [1;33mMEDIUM[0m  <finding>  →  evidence + remediation
  [1;34mINFO[0m    <finding>  →  evidence + remediation
```

> [!IMPORTANT]
> 🚦 **Status:** v5.3.0 on `master`, 114 tests passing. PyPI is still v4.0.0 — install from source for v5.3.0.

## 🤔 Why

Another header checker? This one parses CSP directive by directive, probes
CORS with hostile origins, calibrates soft-404 behaviour before discovery,
and labels CVE matches *version-inferred* — because banners lie.

**🐉 The scanner proposes. The evidence disposes.**

## ✨ Features

| | Module | What it checks |
|---|---|---|
| 🛡️ | **Headers** | 0–100 score + grade; deep CSP, HSTS, XCTO, clickjacking, Referrer-Policy, COOP/COEP/CORP, Permissions-Policy, cache rules |
| 🍪 | **Cookies** | Secure/HttpOnly/SameSite, prefix violations, lifetimes |
| 🌐 | **CORS** *(opt-in)* | Hostile-Origin probes: evil / `null` / lookalike |
| 🔐 | **TLS** | Version/cipher, weak protocols, certificate assessment |
| 📧 | **DNS & email** | SPF, DMARC, DKIM, CAA, MTA-STS, TLS-RPT |
| 📄 | **Well-known** | security.txt, robots.txt, sitemap, SRI, mixed content |
| 🧬 | **Fingerprint** | 60+ WAF signatures, tech stack with versions |
| 🔎 | **Discovery** *(opt-in)* | Ports, subdomains, soft-404-calibrated paths |
| ⚠️ | **CVE** *(opt-in)* | OSV.dev matching + CISA KEV flags, version-inferred |
| 📊 | **Reports** | JSON, CSV, dark HTML dashboard, SARIF 2.1.0, scan diffing |

## 🚀 Quickstart

```bash
git clone https://github.com/juraijmughal378-png/http-auditor-ultra.git
cd http-auditor-ultra
pip install -e .          # Python 3.11+

http-auditor-ultra https://example.com
```

No arguments → interactive menu.

<details><summary>📊 Reports, active modules & CI gate</summary>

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
</details>

## 🎯 Scoring

Earned, not ticked. CSP directive-by-directive: `unsafe-inline` −20,
`unsafe-eval` −10, Report-Only = missing, nonces/`strict-dynamic` credited.
SPF vs RFC 7208 lookup limit, DMARC policy strength, security.txt vs RFC 9116.

## 🧭 Guardrails

> [!WARNING]
> Scan only targets you own or have written permission to test.

- ✅ **Authorised targets only** — written permission before scanning.
- 🎛️ **Active modules are opt-in** — CORS, ports and paths send probes.
- 🪪 **Honest identity** — clear User-Agent, 429/`Retry-After` backoff,
  configurable rate limiting.

## 👥 Contributors

<p align="center"><a href="https://github.com/juraijmughal378-png"><img src="https://github.com/juraijmughal378-png.png?size=80" width="70" alt="Juraij Sadaqat"></a> <a href="https://github.com/Capt-Nouman"><img src="https://github.com/Capt-Nouman.png?size=80" width="70" alt="Capt-Nouman"></a></p>

<p align="center">🐉 <b><a href="https://github.com/juraijmughal378-png">Juraij Sadaqat</a></b> — author, Web Application Penetration Tester | CEH · <a href="https://juraijmughal378-png.github.io/juraij-cyber-portfolio/">Portfolio</a><br>🤝 <b><a href="https://github.com/Capt-Nouman">Capt-Nouman</a></b> — collaborator invite sent, acceptance pending</p>

## 📜 Licence

MIT — see [LICENSE](LICENSE).

<p align="center"><img src="https://github-readme-activity-graph.vercel.app/graph?username=juraijmughal378-png&theme=tokyo-night&hide_border=true&area=true" alt="Contribution activity"></p>

<p align="center"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:2c5364,50:203a43,100:0f2027&height=90&section=footer" alt="footer"></p>
