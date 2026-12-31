"""Record a run's events to a file, and read them back for a replay.

The file is JSON Lines: one event per line, in the order they happened. It
holds only what the event bus already announced, so replaying it needs no
target, no model and no network.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from hydra.core.events import Event

_ENCODING = "utf-8"


class RecordingError(ValueError):
    """Raised when a recording cannot be read."""


def event_to_dict(event: Event) -> dict[str, Any]:
    """Turn an Event into a JSON-friendly dict, for the browser and for recordings."""

    return {
        "kind": event.kind,
        "message": event.message,
        "data": event.data,
        "timestamp": event.timestamp,
    }


def new_recording_path(report_dir: str) -> Path:
    """Return a fresh path for one run's recording, beside its report."""

    return Path(report_dir) / f"events-{datetime.now():%Y%m%d-%H%M%S-%f}.jsonl"


class EventRecorder:
    """Event-bus subscriber that appends every event to one file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, event: Event) -> None:
        """Append one event. Each write is complete, so a killed run stays readable."""

        line = json.dumps(event_to_dict(event), default=str)
        with self.path.open("a", encoding=_ENCODING) as file:
            file.write(line + "\n")


def load_recording(path: Path) -> list[Event]:
    """Read a recorded run. Raises RecordingError if the file is not a recording."""

    try:
        lines = path.read_text(encoding=_ENCODING).splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise RecordingError(f"cannot read recording {path}: {error}") from error
    events = [
        _parse_event(line, f"{path}, line {number}")
        for number, line in enumerate(lines, start=1)
        if line.strip()
    ]
    if not events:
        raise RecordingError(f"recording {path} has no events")
    return events


def _parse_event(line: str, where: str) -> Event:
    """Parse and validate one recorded line."""

    try:
        raw = json.loads(line)
    except json.JSONDecodeError as error:
        raise RecordingError(f"{where} is not valid JSON") from error
    if not (
        isinstance(raw, dict)
        and isinstance(raw.get("kind"), str)
        and isinstance(raw.get("message"), str)
        and isinstance(raw.get("data"), dict)
        and isinstance(raw.get("timestamp"), int | float)
    ):
        raise RecordingError(f"{where} is not a recorded event")
    return Event(raw["kind"], raw["message"], raw["data"], float(raw["timestamp"]))
