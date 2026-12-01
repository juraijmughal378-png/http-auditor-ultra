"""Tests for soft-404 calibration logic."""

from http_auditor_ultra.scanner import Baseline, path_is_real
from http_auditor_ultra.utils import body_digest

BASE = [Baseline(status=404, length=512, digest=body_digest("not found page"))]


def test_same_404_shape_is_not_real():
    assert path_is_real(BASE, 404, 512, body_digest("not found page")) is False


def test_404_status_filtered_even_with_new_body():
    # 404 is not an "interesting" status regardless of body.
    assert path_is_real(BASE, 404, 9999, "differentdigest") is False


def test_genuine_200_is_real():
    assert path_is_real(BASE, 200, 512, body_digest("not found page")) is True


def test_soft404_same_status_same_length_is_not_real():
    spa_base = [Baseline(status=200, length=1000, digest="aaaa")]
    # Same status, near-identical length → the SPA fallback page again.
    assert path_is_real(spa_base, 200, 1020, "bbbb") is False


def test_soft404_different_length_is_real():
    spa_base = [Baseline(status=200, length=1000, digest="aaaa")]
    assert path_is_real(spa_base, 200, 5000, "bbbb") is True


def test_error_status_not_real():
    assert path_is_real(BASE, 500, 100, "x") is False


def test_forbidden_is_real():
    assert path_is_real(BASE, 403, 300, "forbidden-body") is True


def test_no_baseline_still_filters_by_status():
    assert path_is_real([], 200, 100, "x") is True
    assert path_is_real([], 404, 100, "x") is False
