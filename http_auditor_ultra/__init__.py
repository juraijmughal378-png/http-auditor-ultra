"""
HTTP Auditor Ultra — advanced HTTP security auditing framework.

v5.0.0 highlights:
  - Deep security-header scoring with a real CSP parser (not presence-only)
  - Set-Cookie deep-dive (prefix rules, SameSite/Secure pairing)
  - Active CORS probing with hostile origins
  - TLS audit incl. weak-protocol probing and certificate assessment
  - DNS & email-security audit (SPF/DKIM/DMARC/CAA/MTA-STS, HTTP/3 discovery)
  - security.txt (RFC 9116), robots.txt / sitemap, mixed content, SRI
  - WAF (60+ signatures) and technology fingerprinting with versions
  - Port scan, subdomain enumeration, soft-404-calibrated path discovery
  - CVE matching via OSV.dev + CISA KEV flagging (version-inferred, labelled)
  - JSON / CSV / HTML / SARIF reports, scan diffing, CI exit codes
"""

from http_auditor_ultra._version import __version__

__author__: str = "juraij_mughal"

__all__: list[str] = ["__version__", "__author__"]
