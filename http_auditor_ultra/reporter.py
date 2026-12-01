"""Report generation: JSON (stable schema), CSV, HTML dashboard, SARIF 2.1.0.

Report schema::

    {
      "metadata": {"tool", "version", "generated_at", "target_count"},
      "targets":  [{"target", "url", "host", "status_code", "http_version",
                    "score", "grade", "findings": [...], "modules": {...}}],
      "summary":  {"findings_by_severity": {...}, "targets": n}
    }
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import textwrap
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from http_auditor_ultra._version import __version__
from http_auditor_ultra.utils import SEVERITIES, SEVERITY_RANK

TOOL_NAME = "HTTP Auditor Ultra"
TOOL_URI = "https://github.com/juraijmughal378-png/http-auditor-ultra"


def build_report(targets: list[dict]) -> dict:
    """Assemble the canonical report dict from per-target results."""
    counter: Counter[str] = Counter()
    for target in targets:
        for finding in target.get("findings", []):
            counter[finding.get("severity", "info")] += 1
    return {
        "metadata": {
            "tool": TOOL_NAME,
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target_count": len(targets),
        },
        "targets": targets,
        "summary": {
            "targets": len(targets),
            "findings_by_severity": {
                sev: counter.get(sev, 0) for sev in SEVERITIES
            },
            "total_findings": sum(counter.values()),
        },
    }


def write_json(report: dict, path: str | Path) -> None:
    Path(path).write_text(json.dumps(report, indent=2, default=str),
                          encoding="utf-8")


def _all_findings(report: dict):
    for target in report.get("targets", []):
        for finding in target.get("findings", []):
            yield target, finding


def write_csv(report: dict, path: str | Path) -> None:
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["target", "module", "severity", "title", "evidence",
                         "remediation", "confidence", "reference"])
        for target, finding in _all_findings(report):
            writer.writerow([
                target.get("url", ""), finding.get("module", ""),
                finding.get("severity", ""), finding.get("title", ""),
                finding.get("evidence", ""), finding.get("remediation", ""),
                finding.get("confidence", ""), finding.get("reference", ""),
            ])


# --------------------------------------------------------------------- SARIF

_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}


def _rule_id(finding: dict) -> str:
    raw = f"{finding.get('module', 'misc')}::{finding.get('title', '')}"
    return re.sub(r"[^A-Za-z0-9]+", "-", raw).strip("-")[:120]


def build_sarif(report: dict) -> dict:
    """Build a SARIF 2.1.0 log from the report (GitHub code-scanning ready)."""
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for target, finding in _all_findings(report):
        rule_id = _rule_id(finding)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": finding.get("title", rule_id)},
                "fullDescription": {
                    "text": finding.get("remediation") or finding.get("title", "")
                },
                "properties": {
                    "severity": finding.get("severity", "info"),
                    "module": finding.get("module", ""),
                },
            }
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVELS.get(finding.get("severity", "info"), "note"),
            "message": {
                "text": f"{finding.get('title', '')} — "
                        f"{finding.get('evidence', '')}".strip(" —")
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": target.get("url", "")},
                }
            }],
            "properties": {
                "severity": finding.get("severity", "info"),
                "confidence": finding.get("confidence", ""),
                "remediation": finding.get("remediation", ""),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": __version__,
                    "informationUri": TOOL_URI,
                    "rules": sorted(rules.values(), key=lambda r: r["id"]),
                }
            },
            "results": results,
        }],
    }


def write_sarif(report: dict, path: str | Path) -> None:
    Path(path).write_text(json.dumps(build_sarif(report), indent=2),
                          encoding="utf-8")


# ---------------------------------------------------------------------- HTML

_SEVERITY_COLORS = {
    "critical": "#ff4d4f", "high": "#ff7a45", "medium": "#ffc53d",
    "low": "#69b1ff", "info": "#8c9bab",
}

_HTML_CSS = """
body{background:#0d1117;color:#e6edf3;font-family:'Segoe UI',system-ui,sans-serif;
margin:0;padding:24px}
h1{font-size:26px;margin:0 0 4px} h2{font-size:20px;margin-top:32px;color:#7ee8c7}
.sub{color:#8c9bab;margin-bottom:20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;
padding:16px 20px;margin:16px 0}
.score{font-size:34px;font-weight:700}
.grade{font-size:20px;color:#7ee8c7}
table{width:100%;border-collapse:collapse;margin-top:10px}
th,td{border-bottom:1px solid #30363d;padding:8px;text-align:left;
vertical-align:top;font-size:14px}
th{color:#8c9bab;font-weight:600}
.sev{font-weight:700;text-transform:uppercase;font-size:12px;white-space:nowrap}
details{margin-top:10px} summary{cursor:pointer;color:#69b1ff}
pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;
overflow-x:auto;font-size:12px;color:#a5d6a7}
code{color:#ffa657}
"""


def render_html(report: dict) -> str:
    """Render the self-contained dark-themed HTML dashboard."""
    out = io.StringIO()
    meta = report.get("metadata", {})
    summary = report.get("summary", {})
    out.write("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    out.write(f"<title>{TOOL_NAME} — Audit Report</title>")
    out.write(f"<style>{_HTML_CSS}</style></head><body>")
    out.write(f"<h1>🛡️ {TOOL_NAME} <code>v{html.escape(str(meta.get('version', '')))}</code></h1>")
    out.write(
        f"<p class=\"sub\">Generated {html.escape(str(meta.get('generated_at', '')))} · "
        f"{summary.get('targets', 0)} target(s) · "
        f"{summary.get('total_findings', 0)} finding(s) — "
        + ", ".join(
            f"{sev}: {count}"
            for sev, count in summary.get("findings_by_severity", {}).items()
        )
        + "</p>"
    )
    for target in report.get("targets", []):
        out.write("<div class=\"card\">")
        out.write(
            f"<h2>{html.escape(str(target.get('url', '')))}</h2>"
            f"<p><span class=\"score\">{target.get('score', 0)}</span>/100 "
            f"<span class=\"grade\">Grade {html.escape(str(target.get('grade', '')))}</span>"
            f" · HTTP {html.escape(str(target.get('http_version', '')))}"
            f" · status {target.get('status_code', '—')}</p>"
        )
        findings = sorted(
            target.get("findings", []),
            key=lambda f: SEVERITY_RANK.get(f.get("severity", "info"), 99),
        )
        if findings:
            out.write("<table><tr><th>Severity</th><th>Module</th>"
                      "<th>Finding</th><th>Evidence</th><th>Remediation</th></tr>")
            for finding in findings:
                sev = finding.get("severity", "info")
                color = _SEVERITY_COLORS.get(sev, "#8c9bab")
                out.write(
                    f"<tr><td class=\"sev\" style=\"color:{color}\">{sev}</td>"
                    f"<td>{html.escape(str(finding.get('module', '')))}</td>"
                    f"<td>{html.escape(str(finding.get('title', '')))}</td>"
                    f"<td>{html.escape(str(finding.get('evidence', '')))}</td>"
                    f"<td>{html.escape(str(finding.get('remediation', '')))}</td></tr>"
                )
            out.write("</table>")
        modules = target.get("modules", {})
        if modules:
            out.write("<details><summary>Module details</summary><pre>")
            out.write(html.escape(json.dumps(modules, indent=2, default=str)[:20000]))
            out.write("</pre></details>")
        out.write("</div>")
    out.write("</body></html>")
    return out.getvalue()


def write_html(report: dict, path: str | Path) -> None:
    Path(path).write_text(render_html(report), encoding="utf-8")


# ------------------------------------------------------------------- console

_SEV_STYLE: dict[str, tuple[str, str]] = {
    "critical": ("CRITICAL", "1;91"),
    "high": ("HIGH", "91"),
    "medium": ("MEDIUM", "93"),
    "low": ("LOW", "96"),
    "info": ("INFO", "90"),
}


def _paint(text: str, code: str, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def _score_bar(score: int, width: int = 25) -> str:
    filled = round(max(0, min(100, score)) / 100 * width)
    return "█" * filled + "░" * (width - filled)


def _wrap(text: str, indent: str) -> list[str]:
    return textwrap.wrap(text, width=100, initial_indent=indent,
                         subsequent_indent=indent) or [indent.rstrip()]


def _box(lines: list[str], color: bool, code: str = "1") -> list[str]:
    width = max(len(line) for line in lines) if lines else 0
    top = "╔" + "═" * (width + 2) + "╗"
    bottom = "╚" + "═" * (width + 2) + "╝"
    body = [f"║ {line:<{width}} ║" for line in lines]
    return [_paint(top, code, color), *body, _paint(bottom, code, color)]


def format_console(report: dict, *, color: bool = False) -> str:
    """Render the full audit as a styled terminal report.

    Matches the interactive menu's look: boxed target header with the
    score, severity sections with ruled headers, actionable findings
    with evidence and remediation, info findings listed compactly.
    """
    meta = report.get("metadata", {})
    out: list[str] = []
    out.append(_paint(
        f"HTTP AUDITOR ULTRA v{meta.get('version', __version__)}"
        " — AUDIT REPORT", "1;91", color))
    out.append(_paint("For authorised security assessments only.", "90",
                      color))

    for target in report.get("targets", []):
        findings = target.get("findings", [])
        by_sev: dict[str, list[dict]] = {sev: [] for sev in SEVERITIES}
        for finding in findings:
            by_sev.setdefault(finding.get("severity", "info"),
                              []).append(finding)
        score = target.get("score", 0)
        grade = target.get("grade", "F")
        grade_code = "92" if score >= 90 else "93" if score >= 60 else "91"
        status = target.get("status_code")
        http_v = target.get("http_version") or "?"
        http_label = http_v if str(http_v).upper().startswith("HTTP") \
            else f"HTTP {http_v}"

        out.append("")
        header = [
            f"TARGET   {target.get('url', '')}",
            f"STATUS   {status} · {http_label}",
            f"SCORE    {_score_bar(score)} {score}/100 (grade {grade})",
        ]
        out.extend(_box(header, color, grade_code))

        for sev in SEVERITIES:
            group = by_sev.get(sev, [])
            if not group:
                continue
            label, code = _SEV_STYLE[sev]
            out.append("")
            out.append(_paint(f"━━━ [{label}] ({len(group)}) "
                              + "━" * max(3, 58 - len(label)), code, color))
            if sev == "info":
                for finding in group:
                    out.append(f"  · [{finding.get('module', '')}] "
                               f"{finding.get('title', '')}")
                continue
            for finding in group:
                out.append(
                    _paint("  ✗", code, color)
                    + f" [{finding.get('module', '')}] "
                      f"{finding.get('title', '')}")
                evidence = (finding.get("evidence") or "").strip()
                if evidence:
                    out.extend(_wrap(f"Evidence: {evidence}", "      "))
                remediation = (finding.get("remediation") or "").strip()
                if remediation:
                    out.extend(_wrap(f"Fix: {remediation}", "      "))

    summary = report.get("summary", {})
    by_sev_total = summary.get("findings_by_severity", {})
    total = summary.get("total_findings", 0)
    parts = ", ".join(f"{sev}={by_sev_total.get(sev, 0)}"
                      for sev in SEVERITIES if by_sev_total.get(sev, 0))
    out.append("")
    out.extend(_box([
        f"SUMMARY  {summary.get('targets', 0)} target(s) · "
        f"{total} finding(s)" + (f" · {parts}" if parts else ""),
    ], color))
    return "\n".join(out)
