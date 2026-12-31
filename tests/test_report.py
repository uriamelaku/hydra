"""Tests for the HTML report builder."""

from __future__ import annotations

from hydra.core.events import Event
from hydra.core.models import Chain, Finding, Severity, Target, TargetKind
from hydra.report import build_report
from hydra.report.coverage import CoverageTracker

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


def _finding(finding_id: str, title: str) -> Finding:
    return Finding(
        id=finding_id, title=title, severity=Severity.HIGH, head="auth", evidence="e", proof="p"
    )


def test_chain_is_drawn_as_a_graph_with_an_arrow_per_step() -> None:
    findings = [_finding(f"auth-{number}", f"Step {number}") for number in range(1, 6)]
    chain = Chain(narrative="story", findings=findings)

    html = build_report(_TARGET, findings, [chain], run_mode="m", demo=False)

    assert html.count('<path class="arrow"') == 4
    assert html.count('<a class="node high"') == 5
    assert 'href="#auth-5"' in html and 'id="auth-5"' in html


def test_chain_graph_escapes_finding_text() -> None:
    findings = [_finding("auth-1", '"><script>x</script>'), _finding("auth-2", "b")]
    chain = Chain(narrative="<img src=x>", findings=findings)

    html = build_report(_TARGET, findings, [chain], run_mode="m", demo=False)

    assert "<script>" not in html
    assert "<img" not in html


def test_report_shows_coverage_and_escapes_it() -> None:
    tracker = CoverageTracker()
    tracker(Event("recon.fingerprint.done", "reachable"))
    tracker(Event("recon.crawl.done", "crawled", {"limits": ["<b>25 pages</b>"]}))

    html = build_report(_TARGET, [], run_mode="m", demo=False, coverage=tracker.coverage())

    assert "not checked" in html
    assert "&lt;b&gt;25 pages&lt;/b&gt;" in html


def test_report_without_coverage_admits_it() -> None:
    html = build_report(_TARGET, [], run_mode="m", demo=False)
    assert "Coverage was not recorded" in html
