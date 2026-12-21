"""Build the HTML report from verified findings.

This is a pure function: given a target and findings, it returns the report as
an HTML string. Writing it to disk is the caller's job. All finding text is
escaped, since it originates from the model and the target.
"""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path

from hydra.core.models import Chain, Finding, Severity, Target

_TEMPLATE = Path(__file__).parent / "template.html"

# Severities in the order they should appear in the summary.
_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def build_report(target: Target, findings: list[Finding], chains: list[Chain] | None = None) -> str:
    """Render the full HTML report for a run."""

    template = _TEMPLATE.read_text()
    return (
        template.replace("{{TARGET}}", html.escape(target.location))
        .replace("{{GENERATED}}", datetime.now().strftime("%Y-%m-%d %H:%M"))
        .replace("{{SUMMARY}}", _render_summary(findings))
        .replace("{{CHAINS}}", _render_chains(chains or []))
        .replace("{{FINDINGS}}", _render_findings(findings))
    )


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

    counts = {severity: 0 for severity in _SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] += 1

    pills = [
        f'<div class="pill {severity.value}"><b>{counts[severity]}</b> {severity.value}</div>'
        for severity in _SEVERITY_ORDER
        if counts[severity] > 0
    ]
    return "".join(pills) or '<div class="pill"><b>0</b> findings</div>'


def _render_findings(findings: list[Finding]) -> str:
    """Render each finding as a card, most severe first."""

    if not findings:
        return '<div class="empty">No findings reproduced during this run.</div>'

    ordered = sorted(findings, key=lambda f: _SEVERITY_ORDER.index(f.severity))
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
