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

    html = build_report(_TARGET, [finding], run_mode="openai / gpt-4o", demo=False)

    assert "Broken access control" in html
    assert "high" in html
    assert "http://localhost:3000" in html
    assert "enforce ownership checks" in html


def test_report_handles_no_findings() -> None:
    html = build_report(_TARGET, [], run_mode="openai / gpt-4o", demo=False)
    assert "No findings" in html


def test_report_states_run_mode_and_hides_demo_banner_for_real_model() -> None:
    html = build_report(_TARGET, [], run_mode="anthropic / claude-sonnet-5-5", demo=False)
    assert "anthropic / claude-sonnet-5-5" in html
    assert "DEMO MODE" not in html


def test_demo_report_carries_a_visible_warning() -> None:
    html = build_report(_TARGET, [], run_mode="demo (mock model)", demo=True)
    assert "DEMO MODE" in html
    assert "demo (mock model)" in html
