"""Tests for the terminal view: literal messages and the closing coverage summary."""

from __future__ import annotations

import io

from rich.console import Console

from hydra.core.events import Event
from hydra.ui.terminal import TerminalView


def _printed(*events: Event) -> str:
    """Return what the terminal view prints for these events."""

    output = io.StringIO()
    view = TerminalView(Console(file=output, width=200))
    for event in events:
        view(event)
    return output.getvalue()


def test_target_text_is_printed_literally() -> None:
    text = _printed(Event(kind="head.finding", message="[auth] high: odd [/title] text"))
    assert "[auth] high: odd [/title] text" in text


def test_run_ends_with_a_coverage_summary() -> None:
    text = _printed(Event(kind="run.done", message="finished with 0 verified finding(s)"))
    assert "Coverage" in text
    assert "not checked" in text
    assert "Hosts refused: none" in text
