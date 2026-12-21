"""Build the HTML report from verified findings.

This is a pure function: given a target and findings, it returns the report as
an HTML string. Writing it to disk is the caller's job. All finding text is
escaped, since it originates from the model and the target.
"""

from __future__ import annotations

import html
import uuid
from datetime import datetime
from pathlib import Path

from hydra import __version__
from hydra.core.config import DEMO_MODE_NOTICE
from hydra.core.models import SEVERITY_ORDER, Chain, Finding, Target

_TEMPLATE = Path(__file__).parent / "template.html"


def build_report(
    target: Target,
    findings: list[Finding],
    chains: list[Chain] | None = None,
    *,
    run_mode: str,
    demo: bool,
) -> str:
    """Render the full HTML report for a run.

    `run_mode` and `demo` are required so no report can leave out which model
    produced it: a scripted demo must never pass for a real assessment.
    """

    template = _TEMPLATE.read_text(encoding="utf-8")
    return (
        template.replace("{{TARGET}}", html.escape(target.location))
        .replace("{{GENERATED}}", datetime.now().strftime("%Y-%m-%d %H:%M"))
        .replace("{{RUN_MODE}}", html.escape(run_mode))
        .replace("{{REPORT_ID}}", uuid.uuid4().hex[:12])
        .replace("{{VERSION}}", html.escape(__version__))
        .replace("{{DEMO_BANNER}}", _render_demo_banner(demo))
        .replace("{{SUMMARY}}", _render_summary(findings))
        .replace("{{CHAINS}}", _render_chains(chains or []))
        .replace("{{FINDINGS}}", _render_findings(findings))
    )


def _render_demo_banner(demo: bool) -> str:
    """Render the demo-mode warning, or nothing for a real-model run."""

    if not demo:
        return ""
    return f'<div class="demo-banner">{html.escape(DEMO_MODE_NOTICE)}</div>'


def _render_chains(chains: list[Chain]) -> str:
    """Render the attack-chain section, or nothing when there are no chains."""

    if not chains:
        return ""
    cards = []
    for chain in chains:
        steps = " → ".join(html.escape(f.title) for f in chain.findings)
        cards.append(
            f'<div class="chain"><div class="steps">{steps}</div>'
            f'<div class="story">{html.escape(chain.narrative)}</div></div>'
        )
    return '<div class="chains"><h2>Attack chains</h2>' + "".join(cards) + "</div>"


def _render_summary(findings: list[Finding]) -> str:
    """Render one pill per severity that has at least one finding."""

    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] += 1

    pills = [
        f'<div class="pill {severity.value}"><b>{counts[severity]}</b> {severity.value}</div>'
        for severity in SEVERITY_ORDER
        if counts[severity] > 0
    ]
    return "".join(pills) or '<div class="pill"><b>0</b> findings</div>'


def _render_findings(findings: list[Finding]) -> str:
    """Render each finding as a card, most severe first."""

    if not findings:
        return '<div class="empty">No findings reproduced during this run.</div>'

    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    return "".join(_render_finding(finding) for finding in ordered)


def _render_finding(finding: Finding) -> str:
    """Render a single finding card."""

    standard = (
        f'<span class="std">{html.escape(finding.standard)}</span>' if finding.standard else ""
    )
    return (
        f'<div class="finding {finding.severity.value}">'
        f'<h3><span class="sev">{finding.severity.value}</span>'
        f"{standard} {html.escape(finding.title)}</h3>"
        "<dl>"
        f"<dt>Evidence</dt><dd>{html.escape(finding.evidence)}</dd>"
        f"<dt>Proof</dt><dd>{html.escape(finding.proof)}</dd>"
        f"<dt>Fix</dt><dd>{html.escape(finding.recommendation)}</dd>"
        "</dl></div>"
    )
