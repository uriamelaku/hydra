"""Tests for SARIF serialization."""

from __future__ import annotations

import json
from dataclasses import replace

from hydra.core.models import Finding, Severity, Target, TargetKind
from hydra.report.sarif import build_sarif

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")
_FINDING = Finding(
    id="example-1",
    title="Example",
    severity=Severity.INFO,
    head="example",
    evidence="Observed",
    proof="Excluded",
    verified=True,
)


def test_levels_and_locations() -> None:
    levels = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    findings = [replace(_FINDING, severity=severity) for severity in levels]
    log = json.loads(json.dumps(build_sarif(_TARGET, findings)))
    assert log["version"] == "2.1.0"
    results = log["runs"][0]["results"]
    assert [r["level"] for r in results] == list(levels.values())
    for result in results:
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == _TARGET.location


def test_rules_and_optional_details() -> None:
    other = replace(_FINDING, head="other", recommendation="Review", standard="CWE-798")
    run = build_sarif(_TARGET, [_FINDING, other, _FINDING])["runs"][0]
    assert run["tool"]["driver"]["rules"] == [{"id": "example"}, {"id": "other"}]
    first, second, _ = run["results"]
    assert "standard" not in first.get("properties", {})
    assert first["message"]["text"] == "Example\nObserved"
    assert second["ruleId"] == "other"
    assert second["properties"]["standard"] == "CWE-798"
    assert second["message"]["text"].endswith("Recommendation: Review")


def test_empty_report() -> None:
    run = build_sarif(_TARGET, [])["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
