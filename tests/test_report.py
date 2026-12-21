"""Tests for the HTML report builder."""

from __future__ import annotations

from hydra.core.models import Finding, Severity, Target, TargetKind
from hydra.report import build_report

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


def test_report_includes_finding_details() -> None:
    finding = Finding(
        id="auth-1",
        title="Broken access control",
        severity=Severity.HIGH,
        head="auth",
        evidence="GET /api/users/2 leaks another user",
        proof="request /api/users/2",
        recommendation="enforce ownership checks",
        standard="OWASP A01:2021",
        verified=True,
    )

    html = build_report(_TARGET, [finding])

    assert "Broken access control" in html
    assert "high" in html
    assert "http://localhost:3000" in html
    assert "enforce ownership checks" in html


def test_report_handles_no_findings() -> None:
    html = build_report(_TARGET, [])
    assert "No findings" in html
