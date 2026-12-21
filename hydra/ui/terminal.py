"""The terminal view — a live, readable log of a run.

It is an event subscriber: it receives Events and prints them with color. It
holds no logic and never calls back into the pipeline.
"""

from __future__ import annotations

from rich.console import Console

from hydra.core.events import Event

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
}


class TerminalView:
    """Render events to the terminal as they arrive."""

    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()

    def __call__(self, event: Event) -> None:
        """Print one event. Used directly as an event-bus subscriber."""

        color = _KIND_COLORS.get(event.kind) or _COLORS.get(event.kind.split(".", 1)[0], "white")
        self._console.print(f"[{color}]{event.kind}[/{color}]  {event.message}")
