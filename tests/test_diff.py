"""Tests for report diffing."""

from http_auditor_ultra.diff import diff_reports, format_diff


def _report(score, findings):
    return {
        "targets": [{
            "host": "example.com",
            "url": "https://example.com",
            "score": score,
            "grade": "F",
            "findings": findings,
            "modules": {},
        }]
    }


def _finding(module, title, severity="high"):
    return {"module": module, "title": title, "severity": severity,
            "evidence": "", "remediation": "", "confidence": "high",
            "reference": ""}


OLD = _report(40, [_finding("headers", "CSP missing"),
                   _finding("headers", "HSTS missing")])
NEW = _report(65, [_finding("headers", "HSTS missing"),
                   _finding("cookies", "Cookie lacks Secure", "medium")])


def test_diff_new_and_resolved():
    diff = diff_reports(OLD, NEW)
    entry = diff["targets"]["example.com"]
    assert [f["title"] for f in entry["new_findings"]] == ["Cookie lacks Secure"]
    assert [f["title"] for f in entry["resolved_findings"]] == ["CSP missing"]
    assert diff["summary"]["new_findings"] == 1
    assert diff["summary"]["resolved_findings"] == 1


def test_diff_score_delta():
    diff = diff_reports(OLD, NEW)
    assert diff["targets"]["example.com"]["score_delta"] == 25


def test_diff_identical_reports():
    diff = diff_reports(OLD, OLD)
    assert diff["summary"]["new_findings"] == 0
    assert diff["summary"]["resolved_findings"] == 0
    assert diff["targets"]["example.com"]["score_delta"] == 0


def test_format_diff_mentions_host_and_changes():
    text = format_diff(diff_reports(OLD, NEW))
    assert "example.com" in text
    assert "Cookie lacks Secure" in text
    assert "CSP missing" in text
