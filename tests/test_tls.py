"""Tests for certificate assessment helpers (offline)."""

from datetime import datetime, timedelta, timezone

from http_auditor_ultra.tls_auditor import _cert_expiry_days, assess_certificate


def _cert(days_from_now: int, self_signed: bool = False) -> dict:
    when = datetime.now(timezone.utc) + timedelta(days=days_from_now)
    not_after = when.strftime("%b %d %H:%M:%S %Y GMT")
    subject = (("commonName", "example.com"), ("organizationName", "Example"))
    issuer = subject if self_signed else (
        ("commonName", "R3"), ("organizationName", "Let's Encrypt"))
    return {
        "subject": tuple((item,) for item in subject),
        "issuer": tuple((item,) for item in issuer),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
        "notAfter": not_after,
    }


def test_expiry_days_positive():
    days = _cert_expiry_days(_cert(90))
    assert days is not None and 88 <= days <= 90


def test_expiry_days_negative_for_expired():
    days = _cert_expiry_days(_cert(-5))
    assert days is not None and days < 0


def test_expired_certificate_is_critical():
    findings, _ = assess_certificate(_cert(-1), None)
    assert any(f.severity == "critical" for f in findings)


def test_expiring_soon_is_high():
    findings, _ = assess_certificate(_cert(10), None)
    assert any(f.severity == "high" for f in findings)


def test_self_signed_detected():
    findings, details = assess_certificate(_cert(90, self_signed=True), None)
    assert any("self-signed" in f.title for f in findings)
    assert details["sans"] == ["example.com", "www.example.com"]


def test_healthy_certificate_has_no_findings():
    findings, details = assess_certificate(_cert(90), None)
    assert findings == []
    assert details["subject"] == "example.com"
