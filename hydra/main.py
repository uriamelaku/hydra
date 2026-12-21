"""Command-line entry point.

Parses the target, loads settings and scope, wires the terminal view to the
event bus, and runs the orchestrator. Run it with:

    python -m hydra.main --target http://localhost:3000
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from hydra.core.config import Settings, load_settings
from hydra.core.events import EventBus
from hydra.core.models import Target, TargetKind
from hydra.core.orchestrator import Orchestrator
from hydra.core.scope import ScopeError, load_allow_list
from hydra.llm import build_client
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
    return parser.parse_args()


async def _run(target: Target, settings: Settings) -> int:
    """Set up the run and execute it. Returns a process exit code."""

    bus = EventBus()
    bus.subscribe(TerminalView())

    llm = build_client(settings.llm, settings.model, settings.openai_api_key)
    allow_list = load_allow_list(settings.scope_file)
    orchestrator = Orchestrator(settings, bus, llm, allow_list)

    try:
        await orchestrator.run(target)
    except ScopeError as error:
        await bus.emit("scope.refused", f"refused: {error}")
        return 2
    return 0


def main() -> None:
    """Parse arguments and run Hydra."""

    args = _parse_args()
    settings = load_settings()
    target = Target(kind=TargetKind(args.kind), location=args.target)
    exit_code = asyncio.run(_run(target, settings))
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
