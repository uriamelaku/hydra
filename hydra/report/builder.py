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
from urllib.parse import quote

from hydra import __version__
from hydra.core.config import DEMO_MODE_NOTICE
from hydra.core.models import SEVERITY_ORDER, Chain, Finding, Target
from hydra.report.coverage import ClassCoverage, Coverage

_TEMPLATE = Path(__file__).parent / "template.html"

# Attack-chain graph layout, in SVG units.
_NODES_PER_ROW = 3
_NODE_WIDTH = 216
_NODE_HEIGHT = 92
_COLUMN_GAP = 56
_ROW_GAP = 48
_GRAPH_MARGIN = 6

_COVERAGE_UNKNOWN = (
    "Coverage was not recorded for this report, so it cannot say what was checked. "
    "A missing finding does not mean the target is safe."
)


def build_report(
    target: Target,
    findings: list[Finding],
    chains: list[Chain] | None = None,
    *,
    run_mode: str,
    demo: bool,
    coverage: Coverage | None = None,
) -> str:
    """Render the full HTML report for a run.

    `run_mode` and `demo` are required so no report can leave out which model
    produced it: a scripted demo must never pass for a real assessment. Without
    `coverage`, the report says openly that it cannot tell what was checked.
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
        .replace("{{COVERAGE_LINE}}", _render_coverage_line(coverage))
        .replace("{{COVERAGE}}", _render_coverage(coverage))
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
    cards = [
        f'<div class="chain">{_render_chain_graph(chain, number)}'
        f'<div class="story">{html.escape(chain.narrative)}</div></div>'
        for number, chain in enumerate(chains, start=1)
    ]
    return '<div class="chains"><h2>Attack chains</h2>' + "".join(cards) + "</div>"


def _render_chain_graph(chain: Chain, number: int) -> str:
    """Draw one chain as a graph: a box per finding, an arrow per step.

    `number` keeps the arrowhead's id unique when a report has several chains.
    """

    count = len(chain.findings)
    rows = (count + _NODES_PER_ROW - 1) // _NODES_PER_ROW
    columns = min(count, _NODES_PER_ROW)
    width = columns * _NODE_WIDTH + (columns - 1) * _COLUMN_GAP + 2 * _GRAPH_MARGIN
    height = rows * _NODE_HEIGHT + (rows - 1) * _ROW_GAP + 2 * _GRAPH_MARGIN
    marker = f"arrowhead-{number}"
    arrows = "".join(_render_arrow(step, marker) for step in range(count - 1))
    nodes = "".join(_render_node(finding, step) for step, finding in enumerate(chain.findings))
    return (
        f'<svg class="graph" viewBox="0 0 {width} {height}" width="{width}" role="group" '
        f'aria-label="Attack chain with {count} steps">'
        f'<defs><marker id="{marker}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" '
        'markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10 z"/></marker></defs>'
        f"{arrows}{nodes}</svg>"
    )


def _node_position(step: int) -> tuple[int, int]:
    """Return the top-left corner of the box for one step."""

    row, column = divmod(step, _NODES_PER_ROW)
    return (
        _GRAPH_MARGIN + column * (_NODE_WIDTH + _COLUMN_GAP),
        _GRAPH_MARGIN + row * (_NODE_HEIGHT + _ROW_GAP),
    )


def _render_arrow(step: int, marker: str) -> str:
    """Draw the arrow from one step to the next, wrapping down to a new row if needed."""

    x, y = _node_position(step)
    next_x, next_y = _node_position(step + 1)
    if next_y == y:
        middle = y + _NODE_HEIGHT // 2
        path = f"M{x + _NODE_WIDTH} {middle} H{next_x - 2}"
    else:
        start, end = x + _NODE_WIDTH // 2, next_x + _NODE_WIDTH // 2
        between_rows = next_y - _ROW_GAP // 2
        path = f"M{start} {y + _NODE_HEIGHT} V{between_rows} H{end} V{next_y - 2}"
    return f'<path class="arrow" d="{path}" marker-end="url(#{marker})"/>'


def _render_node(finding: Finding, step: int) -> str:
    """Draw one finding as a box that links to its full card below."""

    x, y = _node_position(step)
    title = html.escape(finding.title)
    return (
        f'<foreignObject x="{x}" y="{y}" width="{_NODE_WIDTH}" height="{_NODE_HEIGHT}">'
        f'<a class="node {finding.severity.value}" href="#{quote(finding.id)}" title="{title}">'
        f'<span class="step">{step + 1}</span>'
        f'<span class="sev">{finding.severity.value}</span>'
        f'<span class="name">{title}</span></a></foreignObject>'
    )


def _render_coverage_line(coverage: Coverage | None) -> str:
    """Render the one-line coverage summary shown at the top of the report."""

    if coverage is None:
        return html.escape(_COVERAGE_UNKNOWN)
    return f'<b>Coverage:</b> {html.escape(coverage.headline)}. <a href="#coverage">Details</a>'


def _render_coverage(coverage: Coverage | None) -> str:
    """Render what was checked, what was not, and where the run was cut short."""

    if coverage is None:
        return ""
    rows = "".join(_render_class_coverage(item) for item in coverage.classes)
    facts = "".join(
        f"<dt>{html.escape(fact.name)}</dt><dd>{html.escape(fact.value)}</dd>"
        for fact in coverage.facts
    )
    return (
        '<section class="coverage" id="coverage"><h2>Coverage</h2>'
        "<table><thead><tr><th>Class</th><th>Status</th><th>Why</th></tr></thead>"
        f"<tbody>{rows}</tbody></table><dl>{facts}</dl></section>"
    )


def _render_class_coverage(item: ClassCoverage) -> str:
    """Render one class as a table row."""

    style = item.status.value.replace(" ", "-")
    return (
        f"<tr><td>{html.escape(item.label)}</td>"
        f'<td><span class="status {style}">{item.status.value}</span></td>'
        f"<td>{html.escape(item.reason)}</td></tr>"
    )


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
        return (
            '<div class="empty">No findings reproduced during this run. '
            "This covers only what was checked; see the coverage line above.</div>"
        )

    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    return "".join(_render_finding(finding) for finding in ordered)


def _render_finding(finding: Finding) -> str:
    """Render a single finding card."""

    standard = (
        f'<span class="std">{html.escape(finding.standard)}</span>' if finding.standard else ""
    )
    return (
        f'<div class="finding {finding.severity.value}" id="{html.escape(finding.id)}">'
        f'<h3><span class="sev">{finding.severity.value}</span>'
        f"{standard} {html.escape(finding.title)}</h3>"
        "<dl>"
        f"<dt>Evidence</dt><dd>{html.escape(finding.evidence)}</dd>"
        f"<dt>Proof</dt><dd>{html.escape(finding.proof)}</dd>"
        f"<dt>Fix</dt><dd>{html.escape(finding.recommendation)}</dd>"
        "</dl></div>"
    )
