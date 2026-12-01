"""Tests for CVSS scoring helpers in the CVE module."""

from http_auditor_ultra.cve import cvss31_base_score, severity_for_score


def test_cvss_network_full_impact():
    assert cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_cvss_confidentiality_only():
    assert cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5


def test_cvss_no_impact_is_zero():
    assert cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_cvss_local_low():
    score = cvss31_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert score is not None and 0 < score < 4


def test_cvss_garbage_returns_none():
    assert cvss31_base_score("not-a-vector") is None
    assert cvss31_base_score("") is None


def test_severity_bands():
    assert severity_for_score(9.5) == "critical"
    assert severity_for_score(7.0) == "high"
    assert severity_for_score(4.0) == "medium"
    assert severity_for_score(0.1) == "low"
    assert severity_for_score(0.0) == "info"
    assert severity_for_score(None) == "medium"
