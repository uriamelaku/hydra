"""Replay a recorded run in the live dashboard, for repeatable demos.

    python -m hydra.dashboard.replay reports/events-<time>.jsonl

Nothing is attacked: only the recorded events are shown again, and the page says
that it is a replay.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from hydra.core.config import ConfigError, load_settings
from hydra.dashboard.recording import RecordingError, load_recording
from hydra.dashboard.server import create_replay_app, serve_app


def main() -> None:
    """Load the recording named on the command line and serve it."""

    parser = argparse.ArgumentParser(description="Replay a recorded Hydra run in the dashboard")
    parser.add_argument("recording", type=Path, help="an events-*.jsonl file from an earlier run")
    args = parser.parse_args()
    try:
        settings = load_settings()
        events = load_recording(args.recording)
    except (ConfigError, RecordingError) as error:
        sys.exit(f"error: {error}")
    serve_app(create_replay_app(events), settings)


if __name__ == "__main__":
    main()
