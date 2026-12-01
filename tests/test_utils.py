"""Tests for shared utilities."""

import pytest

from http_auditor_ultra.utils import (
    grade_for_score,
    host_of,
    normalize_url,
    severity_at_or_above,
)


def test_normalize_bare_domain():
    assert normalize_url("example.com") == "https://example.com"


def test_normalize_keeps_scheme():
    assert normalize_url("http://example.com/x") == "http://example.com/x"


def test_normalize_rejects_bad_scheme():
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com")


def test_normalize_rejects_empty():
    with pytest.raises(ValueError):
        normalize_url("   ")


def test_host_of():
    assert host_of("https://Sub.Example.com:8443/path") == "sub.example.com"
    assert host_of("example.com") == "example.com"


def test_grade_boundaries():
    assert grade_for_score(100) == "A+"
    assert grade_for_score(94) == "A"
    assert grade_for_score(85) == "B"
    assert grade_for_score(75) == "C"
    assert grade_for_score(65) == "D"
    assert grade_for_score(55) == "E"
    assert grade_for_score(10) == "F"


def test_severity_ordering():
    assert severity_at_or_above("critical", "low") is True
    assert severity_at_or_above("medium", "high") is False
    assert severity_at_or_above("high", "high") is True
