"""Convert verified findings to a SARIF log without writing files."""

from __future__ import annotations

from typing import Any

from hydra import __version__
from hydra.core.config import DEMO_MODE_NOTICE
from hydra.core.models import Finding, Severity, Target

_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def build_sarif(
    target: Target, findings: list[Finding], *, run_mode: str, demo: bool
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log (as a plain dict) from verified findings.

    As in the HTML report, `run_mode` and `demo` are required so a scripted
    demo can never pass for a real assessment.
    """

    heads = dict.fromkeys(f.head for f in findings)
    driver = {
        "name": "Hydra",
        "version": __version__,
        "rules": [{"id": head} for head in heads],
    }
    properties: dict[str, Any] = {"runMode": run_mode, "demo": demo}
    if demo:
        properties["notice"] = DEMO_MODE_NOTICE
    run = {
        "tool": {"driver": driver},
        "results": [_result(target, finding) for finding in findings],
        "properties": properties,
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
