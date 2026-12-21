"""Convert verified findings to a SARIF log without writing files."""

from __future__ import annotations

from typing import Any

from hydra.core.models import Finding, Severity, Target

_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def build_sarif(target: Target, findings: list[Finding]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log (as a plain dict) from verified findings."""

    heads = dict.fromkeys(f.head for f in findings)
    driver = {
        "name": "Hydra",
        "version": "0.1.0",
        "rules": [{"id": head} for head in heads],
    }
    run = {
        "tool": {"driver": driver},
        "results": [_result(target, finding) for finding in findings],
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def _result(target: Target, finding: Finding) -> dict[str, Any]:
    """Describe one finding at the scanned artifact."""

    lines = [finding.title, finding.evidence]
    if finding.recommendation:
        lines.append(f"Recommendation: {finding.recommendation}")
    location = {"physicalLocation": {"artifactLocation": {"uri": target.location}}}
    result: dict[str, Any] = {
        "ruleId": finding.head,
        "level": _LEVELS[finding.severity],
        "message": {"text": "\n".join(lines)},
        "locations": [location],
    }
    if finding.standard:
        result["properties"] = {"standard": finding.standard}
    return result
