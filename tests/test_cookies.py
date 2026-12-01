"""Tests for the cookie deep-dive."""

from http_auditor_ultra.cookies import (
    analyze_cookies,
    extract_set_cookie_headers,
    parse_set_cookie,
)

HTTPS = "https://example.com/"


def titles(result):
    return [f.title for f in result.findings]


def test_parse_set_cookie_attributes():
    info = parse_set_cookie(
        "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"
    )
    assert info is not None
    assert info.name == "sessionid"
    assert info.secure and info.httponly
    assert info.samesite == "Lax"
    assert info.max_age == 3600
    assert info.path == "/"


def test_parse_garbage_returns_none():
    assert parse_set_cookie("not-a-cookie") is None


def test_session_cookie_without_secure_is_medium():
    result = analyze_cookies(["sessionid=abc; Path=/; HttpOnly; SameSite=Lax"], HTTPS)
    secure = [f for f in result.findings if "Secure flag" in f.title]
    assert secure and secure[0].severity == "medium"


def test_missing_httponly_and_samesite():
    result = analyze_cookies(["prefs=dark; Path=/; Secure"], HTTPS)
    assert any("HttpOnly" in t for t in titles(result))
    assert any("SameSite" in t for t in titles(result))


def test_samesite_none_without_secure_is_high():
    result = analyze_cookies(
        ["tracking=1; Path=/; SameSite=None; HttpOnly"], HTTPS)
    finding = [f for f in result.findings if "SameSite=None" in f.title]
    assert finding and finding[0].severity == "high"


def test_samesite_none_with_secure_is_fine():
    result = analyze_cookies(
        ["tracking=1; Path=/; SameSite=None; Secure; HttpOnly"], HTTPS)
    assert not any("SameSite=None" in t for t in titles(result))


def test_host_prefix_violations():
    result = analyze_cookies(
        ["__Host-id=1; Path=/app; Domain=example.com; HttpOnly"], HTTPS)
    finding = [f for f in result.findings
               if "violates the __Host- prefix" in f.title]
    assert finding and finding[0].severity == "medium"


def test_host_prefix_compliant():
    result = analyze_cookies(
        ["__Host-id=1; Path=/; Secure; HttpOnly; SameSite=Lax"], HTTPS)
    assert not any("violates" in t for t in titles(result))


def test_secure_prefix_violation():
    result = analyze_cookies(
        ["__Secure-id=1; Path=/; HttpOnly; SameSite=Lax"], HTTPS)
    assert any("__Secure-" in t for t in titles(result))


def test_excessive_lifetime():
    result = analyze_cookies(
        ["prefs=1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=99999999"],
        HTTPS)
    assert any("excessive lifetime" in t for t in titles(result))


def test_domain_attribute_info():
    result = analyze_cookies(
        ["prefs=1; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=example.com"],
        HTTPS)
    assert any("parent domain" in t for t in titles(result))


def test_extract_from_plain_dict():
    headers = {"Set-Cookie": "a=1; Path=/, b=2; Path=/"}
    values = extract_set_cookie_headers(headers)
    assert len(values) == 2
