"""Tests for JSON/CSV/HTML/SARIF report generation."""

import json

from http_auditor_ultra.reporter import (
    build_report,
    build_sarif,
    render_html,
    write_csv,
    write_json,
)


def _target():
    return {
        "target": "https://example.com",
        "url": "https://example.com",
        "host": "example.com",
        "status_code": 200,
        "http_version": "HTTP/2",
        "score": 42,
        "grade": "F",
        "findings": [
            {"module": "headers", "title": "CSP missing", "severity": "high",
             "evidence": "no header", "remediation": "add one",
             "confidence": "high", "reference": ""},
            {"module": "dns", "title": "No CAA", "severity": "info",
             "evidence": "", "remediation": "", "confidence": "high",
             "reference": ""},
        ],
        "modules": {"headers": {}},
    }


def test_build_report_summary():
    report = build_report([_target()])
    assert report["metadata"]["version"] == "5.1.0"
    assert report["summary"]["total_findings"] == 2
    assert report["summary"]["findings_by_severity"]["high"] == 1
    assert report["summary"]["findings_by_severity"]["info"] == 1


def test_sarif_shape():
    sarif = build_sarif(build_report([_target()]))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "HTTP Auditor Ultra"
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert len(run["results"]) == 2
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert any(level == "error" for level in levels.values())
    assert any(level == "note" for level in levels.values())


def test_json_round_trip(tmp_path):
    report = build_report([_target()])
    path = tmp_path / "report.json"
    write_json(report, path)
    loaded = json.loads(path.read_text())
    assert loaded["targets"][0]["host"] == "example.com"


def test_csv_rows(tmp_path):
    report = build_report([_target()])
    path = tmp_path / "report.csv"
    write_csv(report, path)
    lines = path.read_text().strip().splitlines()
    assert lines[0].startswith("target,module,severity")
    assert len(lines) == 3  # header + 2 findings


def test_html_render_escapes_and_contains_score():
    report = build_report([_target()])
    page = render_html(report)
    assert "example.com" in page
    assert "42" in page
    assert "CSP missing" in page


def test_html_escapes_markup_in_findings():
    target = _target()
    target["findings"][0]["title"] = "<script>alert(1)</script>"
    page = render_html(build_report([target]))
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_format_console_full_report():
    from http_auditor_ultra.reporter import build_report, format_console
    report = build_report([{
        "target": "https://example.com", "url": "https://example.com",
        "host": "example.com", "status_code": 200, "http_version": "2",
        "score": 49, "grade": "F",
        "findings": [
            {"module": "headers", "severity": "high",
             "title": "Missing Content-Security-Policy",
             "evidence": "No CSP header in response",
             "remediation": "Add a Content-Security-Policy header",
             "confidence": "high", "reference": ""},
            {"module": "webchecks", "severity": "info",
             "title": "security.txt not found", "evidence": "",
             "remediation": "", "confidence": "high", "reference": ""},
        ],
        "modules": {},
    }])
    text = format_console(report)
    assert "HTTP AUDITOR ULTRA" in text
    assert "49/100" in text and "grade F" in text
    assert "[HIGH]" in text and "Missing Content-Security-Policy" in text
    assert "Evidence:" in text and "Fix:" in text
    assert "security.txt not found" in text
    assert "SUMMARY" in text
    colored = format_console(report, color=True)
    assert "\033[" in colored
