"""Tests for the deep header/CSP scoring engine."""

from http_auditor_ultra.headers import analyze_headers, parse_csp

GOOD_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'self'"
    ),
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
}

HTTPS = "https://example.com/"


def titles(result):
    return [f.title for f in result.findings]


def test_parse_csp():
    policy = parse_csp("default-src 'self'; script-src 'self' https://cdn.example.com")
    assert policy["default-src"] == ["'self'"]
    assert policy["script-src"] == ["'self'", "https://cdn.example.com"]


def test_empty_headers_score():
    result = analyze_headers({}, HTTPS)
    # 100 - 25 (CSP) - 20 (HSTS) - 5 (XCTO) - 10 (clickjacking)
    #     - 5 (referrer) - 3 (COOP) = 32
    assert result.score == 32
    assert result.grade == "F"


def test_good_headers_score_100():
    result = analyze_headers(GOOD_HEADERS, HTTPS)
    assert result.score == 100
    assert result.grade == "A+"


def test_missing_csp_finding():
    result = analyze_headers({}, HTTPS)
    assert any("Content-Security-Policy header missing" in t for t in titles(result))


def test_report_only_counts_as_missing():
    headers = dict(GOOD_HEADERS)
    headers["Content-Security-Policy-Report-Only"] = headers.pop(
        "Content-Security-Policy")
    result = analyze_headers(headers, HTTPS)
    assert any("Report-Only" in t for t in titles(result))
    assert result.score == 75  # only the 25-point CSP deduction


def test_csp_unsafe_inline_penalised():
    headers = dict(GOOD_HEADERS)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    )
    result = analyze_headers(headers, HTTPS)
    assert any("unsafe-inline' scripts" in t for t in titles(result))
    assert result.score == 80


def test_csp_nonce_neutralises_unsafe_inline():
    headers = dict(GOOD_HEADERS)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'nonce-r4nd0m' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    )
    result = analyze_headers(headers, HTTPS)
    assert not any("unsafe-inline' scripts" in t for t in titles(result))
    assert any("nonces/hashes" in t for t in titles(result))


def test_csp_unsafe_eval_and_wildcard():
    headers = dict(GOOD_HEADERS)
    headers["Content-Security-Policy"] = (
        "default-src * 'unsafe-eval'; object-src 'none'; base-uri 'self'"
    )
    result = analyze_headers(headers, HTTPS)
    assert any("unsafe-eval" in t for t in titles(result))
    assert any("wildcard" in t for t in titles(result))


def test_csp_strict_dynamic_positive():
    headers = dict(GOOD_HEADERS)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'strict-dynamic' 'nonce-x'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    )
    result = analyze_headers(headers, HTTPS)
    assert any("strict-dynamic" in t for t in titles(result))


def test_hsts_short_max_age():
    headers = dict(GOOD_HEADERS)
    headers["Strict-Transport-Security"] = "max-age=1000; includeSubDomains"
    result = analyze_headers(headers, HTTPS)
    assert any("below six months" in t for t in titles(result))


def test_hsts_preload_ready():
    result = analyze_headers(GOOD_HEADERS, HTTPS)
    assert any("preload-ready" in t for t in titles(result))


def test_hsts_not_required_over_http():
    result = analyze_headers({}, "http://example.com/")
    assert not any("Strict-Transport-Security" in t for t in titles(result))


def test_xfo_prevents_clickjacking_finding():
    headers = dict(GOOD_HEADERS)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"
    )
    result = analyze_headers(headers, HTTPS)
    assert not any("clickjacking" in t for t in titles(result))


def test_cacheable_cookie_response():
    result = analyze_headers(GOOD_HEADERS, HTTPS, has_cookies=True)
    assert any("cacheable" in t for t in titles(result))
    headers = dict(GOOD_HEADERS)
    headers["Cache-Control"] = "no-store, private"
    result = analyze_headers(headers, HTTPS, has_cookies=True)
    assert not any("cacheable" in t for t in titles(result))
