"""Tests for CLI exit-code semantics and argument parsing."""

from http_auditor_ultra.cli import build_parser, compute_exit_code


def _report(findings, error=False):
    target = {"host": "example.com", "url": "https://example.com",
              "findings": findings}
    if error:
        target["error"] = "unreachable"
    return {"targets": [target]}


def test_exit_clean_is_zero():
    assert compute_exit_code(_report([]), "high", False) == 0


def test_exit_info_only_is_zero():
    report = _report([{"severity": "info"}])
    assert compute_exit_code(report, "high", False) == 0


def test_exit_high_finding_is_one():
    report = _report([{"severity": "high"}])
    assert compute_exit_code(report, "high", False) == 1


def test_exit_medium_below_threshold_is_zero():
    report = _report([{"severity": "medium"}])
    assert compute_exit_code(report, "high", False) == 0
    assert compute_exit_code(report, "medium", False) == 1


def test_exit_critical_trips_low_threshold():
    report = _report([{"severity": "critical"}])
    assert compute_exit_code(report, "low", False) == 1


def test_exit_all_targets_error_is_two():
    report = _report([{"severity": "medium"}], error=True)
    assert compute_exit_code(report, "high", False) == 2


def test_exit_no_targets_is_two():
    assert compute_exit_code({"targets": []}, "high", False) == 2


def test_exit_fatal_is_two():
    assert compute_exit_code(_report([]), "high", True) == 2


def test_parser_defaults():
    args = build_parser().parse_args(["example.com"])
    assert args.target == "example.com"
    assert args.cors is False
    assert args.cve is False
    assert args.fail_on is None


def test_parser_module_flags():
    args = build_parser().parse_args(
        ["example.com", "--cors", "--cve", "--scan-ports",
         "--custom-ports", "80,443", "--fail-on", "medium", "--sarif", "o.sarif"]
    )
    assert args.cors and args.cve and args.scan_ports
    assert args.custom_ports == "80,443"
    assert args.fail_on == "medium"
    assert args.sarif_path == "o.sarif"
