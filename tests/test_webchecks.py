"""Tests for security.txt validation (RFC 9116)."""

from datetime import datetime, timedelta, timezone

from http_auditor_ultra.webchecks import parse_security_txt, validate_security_txt

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


def _future(days: int) -> str:
    return (NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_parse_fields():
    fields = parse_security_txt(
        "Contact: mailto:sec@example.com\nExpires: 2027-01-01T00:00:00Z\n"
        "# comment\nPolicy: https://example.com/policy\n"
    )
    assert fields["contact"] == ["mailto:sec@example.com"]
    assert fields["policy"] == ["https://example.com/policy"]


def test_valid_file_has_no_findings():
    text = f"Contact: mailto:sec@example.com\nExpires: {_future(180)}\n"
    findings, details = validate_security_txt(text, now=NOW)
    assert findings == []
    assert details["expires"]


def test_missing_contact():
    findings, _ = validate_security_txt(f"Expires: {_future(30)}\n", now=NOW)
    assert any("Contact" in f.title for f in findings)
    assert findings[0].severity == "medium"


def test_missing_expires():
    findings, _ = validate_security_txt("Contact: mailto:a@b.com\n", now=NOW)
    assert any("Expires" in f.title for f in findings)


def test_expired_file():
    text = f"Contact: mailto:sec@example.com\nExpires: {_future(-10)}\n"
    findings, _ = validate_security_txt(text, now=NOW)
    assert any("expired" in f.title for f in findings)


def test_expires_too_far_ahead():
    text = f"Contact: mailto:sec@example.com\nExpires: {_future(800)}\n"
    findings, _ = validate_security_txt(text, now=NOW)
    assert any("over a year" in f.title for f in findings)


def test_unparseable_expires():
    text = "Contact: mailto:sec@example.com\nExpires: next Tuesday-ish\n"
    findings, _ = validate_security_txt(text, now=NOW)
    assert any("not RFC 3339" in f.title for f in findings)
