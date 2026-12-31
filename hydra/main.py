"""Command-line entry point.

Parses the target, loads settings and scope, wires the terminal view to the
event bus, and runs the orchestrator. Run it with:

    python -m hydra.main --target http://localhost:3000
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from hydra.core.config import ConfigError, Settings, load_settings
from hydra.core.events import EventBus
from hydra.core.models import Finding, Target, TargetKind
from hydra.core.run import build_orchestrator
from hydra.core.scope import ScopeError
from hydra.report.sarif import build_sarif
from hydra.ui.terminal import TerminalView


def _parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(description="Hydra — autonomous security testing agent")
    parser.add_argument("--target", required=True, help="target location (URL or file path)")
    parser.add_argument(
        "--kind",
        choices=[kind.value for kind in TargetKind],
        default=TargetKind.WEB.value,
        help="kind of target (default: web)",
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="serve the live web dashboard instead of printing to the terminal",
    )
    parser.add_argument(
        "--format",
        choices=["html", "sarif", "both"],
        default="html",
        help="report format(s) to write (default: html)",
    )
    return parser.parse_args()


def _write_sarif(target: Target, findings: list[Finding]) -> None:
    """Save the terminal run's SARIF log."""

    sarif_path = Path("reports/report.sarif")
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(target, findings), indent=2), encoding="utf-8")


async def _run(target: Target, settings: Settings, report_format: str = "html") -> int:
    """Run in the terminal and return a process exit code."""

    bus = EventBus()
    bus.subscribe(TerminalView())
    orchestrator = build_orchestrator(settings, bus)

    try:
        findings = await orchestrator.run(target)
    except ScopeError as error:
        await bus.emit("scope.refused", f"refused: {error}")
        return 2
    if report_format in {"sarif", "both"}:
        _write_sarif(target, findings)
    return 0


def main() -> None:
    """Parse arguments and run Hydra, in the terminal or via the dashboard."""

    args = _parse_args()
    try:
        settings = load_settings()
    except ConfigError as error:
        sys.exit(f"configuration error: {error}")
    target = Target(kind=TargetKind(args.kind), location=args.target)

    if args.dashboard:
        from hydra.dashboard.server import serve

        serve(target, settings)
        return

    exit_code = asyncio.run(_run(target, settings, args.format))
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
