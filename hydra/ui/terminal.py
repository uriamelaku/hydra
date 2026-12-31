"""The terminal view — a live, readable log of a run.

It is an event subscriber: it receives Events and prints them with color. It
holds no logic and never calls back into the pipeline.
"""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape

from hydra.core.events import Event
from hydra.report.coverage import RUN_END_KINDS, Coverage, CoverageStatus, CoverageTracker

# Pick a color by the first segment of the event kind.
_COLORS = {
    "scope": "yellow",
    "recon": "cyan",
    "head": "magenta",
    "chain": "blue",
    "verify": "green",
    "run": "bold white",
}

# Specific kinds that must stand out from the rest of their group.
_KIND_COLORS = {
    "run.demo": "bold red",
    "run.failed": "bold red",
}

_COVERAGE_COLORS = {
    CoverageStatus.CHECKED: "green",
    CoverageStatus.NOT_APPLICABLE: "white",
    CoverageStatus.NOT_CHECKED: "yellow",
}


class TerminalView:
    """Render events to the terminal as they arrive."""

    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()
        self._coverage = CoverageTracker()

    def __call__(self, event: Event) -> None:
        """Print one event, and the coverage once the run ends."""

        color = _KIND_COLORS.get(event.kind) or _COLORS.get(event.kind.split(".", 1)[0], "white")
        # Messages carry text from the model and the target: never read them as markup.
        self._console.print(f"[{color}]{event.kind}[/{color}]  {escape(event.message)}")

        self._coverage(event)
        if event.kind in RUN_END_KINDS:
            self._print_coverage(self._coverage.coverage())

    def _print_coverage(self, coverage: Coverage) -> None:
        """Print what was and was not checked, one line per class."""

        self._console.print(f"\n[bold]Coverage[/bold]  {coverage.headline}")
        for item in coverage.classes:
            color = _COVERAGE_COLORS[item.status]
            self._console.print(
                f"  [{color}]{item.status.value:<14}[/{color}]  "
                f"{escape(item.label)} ({escape(item.reason)})"
            )
        for fact in coverage.facts:
            self._console.print(f"  {fact.name}: {escape(fact.value)}")
