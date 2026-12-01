"""Diff two JSON reports: what appeared, what was fixed, how scores moved."""

from __future__ import annotations

import json
from pathlib import Path


def load_report(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _index(report: dict) -> dict[str, dict]:
    indexed: dict[str, dict] = {}
    for target in report.get("targets", []):
        host = target.get("host") or target.get("url", "")
        findings = {
            f"{f.get('module', '')}::{f.get('title', '')}": f
            for f in target.get("findings", [])
        }
        indexed[host] = {
            "score": target.get("score"),
            "grade": target.get("grade"),
            "findings": findings,
        }
    return indexed


def diff_reports(old: dict, new: dict) -> dict:
    """Compare *old* and *new* report dicts (both in the v5 JSON schema)."""
    old_index = _index(old)
    new_index = _index(new)
    per_target: dict[str, dict] = {}
    total_new = 0
    total_resolved = 0
    for host in sorted(set(old_index) | set(new_index)):
        old_entry = old_index.get(host, {"score": None, "findings": {}})
        new_entry = new_index.get(host, {"score": None, "findings": {}})
        appeared = sorted(set(new_entry["findings"]) - set(old_entry["findings"]))
        resolved = sorted(set(old_entry["findings"]) - set(new_entry["findings"]))
        total_new += len(appeared)
        total_resolved += len(resolved)
        old_score = old_entry.get("score")
        new_score = new_entry.get("score")
        delta = None
        if isinstance(old_score, int) and isinstance(new_score, int):
            delta = new_score - old_score
        per_target[host] = {
            "old_score": old_score,
            "new_score": new_score,
            "score_delta": delta,
            "new_findings": [
                new_entry["findings"][key] for key in appeared
            ],
            "resolved_findings": [
                old_entry["findings"][key] for key in resolved
            ],
        }
    return {
        "targets": per_target,
        "summary": {
            "new_findings": total_new,
            "resolved_findings": total_resolved,
            "targets_compared": len(per_target),
        },
    }


def format_diff(diff: dict) -> str:
    """Human-readable one-screen summary of a diff."""
    lines: list[str] = []
    summary = diff.get("summary", {})
    lines.append(
        f"Diff: {summary.get('new_findings', 0)} new finding(s), "
        f"{summary.get('resolved_findings', 0)} resolved, across "
        f"{summary.get('targets_compared', 0)} target(s)."
    )
    for host, entry in diff.get("targets", {}).items():
        delta = entry.get("score_delta")
        delta_text = f"{delta:+d}" if isinstance(delta, int) else "n/a"
        lines.append(
            f"\n== {host}: score {entry.get('old_score')} → "
            f"{entry.get('new_score')} ({delta_text})"
        )
        for finding in entry.get("new_findings", []):
            lines.append(
                f"  + [{finding.get('severity', '?')}] "
                f"{finding.get('module', '')}: {finding.get('title', '')}"
            )
        for finding in entry.get("resolved_findings", []):
            lines.append(
                f"  - [{finding.get('severity', '?')}] "
                f"{finding.get('module', '')}: {finding.get('title', '')}"
            )
    return "\n".join(lines)
