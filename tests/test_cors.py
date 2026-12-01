"""Tests for the active CORS evaluator (pure logic)."""

from http_auditor_ultra.cors import EVIL_ORIGIN, evaluate_cors_response


def test_reflection_with_credentials_is_critical():
    verdict = evaluate_cors_response(EVIL_ORIGIN, {
        "Access-Control-Allow-Origin": EVIL_ORIGIN,
        "Access-Control-Allow-Credentials": "true",
    })
    assert verdict is not None and verdict[0] == "critical"


def test_reflection_without_credentials_is_high():
    verdict = evaluate_cors_response(EVIL_ORIGIN, {
        "Access-Control-Allow-Origin": EVIL_ORIGIN,
    })
    assert verdict is not None and verdict[0] == "high"


def test_null_origin_with_credentials_is_high():
    verdict = evaluate_cors_response("null", {
        "Access-Control-Allow-Origin": "null",
        "Access-Control-Allow-Credentials": "true",
    })
    assert verdict is not None and verdict[0] == "high"


def test_wildcard_with_credentials_is_high():
    verdict = evaluate_cors_response(EVIL_ORIGIN, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    })
    assert verdict is not None and verdict[0] == "high"


def test_wildcard_without_credentials_is_ok():
    verdict = evaluate_cors_response(EVIL_ORIGIN, {
        "Access-Control-Allow-Origin": "*",
    })
    assert verdict is None


def test_no_acao_header_is_ok():
    assert evaluate_cors_response(EVIL_ORIGIN, {}) is None


def test_unrelated_fixed_origin_is_ok():
    verdict = evaluate_cors_response(EVIL_ORIGIN, {
        "Access-Control-Allow-Origin": "https://app.example.com",
        "Access-Control-Allow-Credentials": "true",
    })
    assert verdict is None
