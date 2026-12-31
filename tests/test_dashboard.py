"""Tests for the dashboard broadcaster: buffering, replay and broadcast."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hydra.core.events import Event
from hydra.dashboard import server
from hydra.dashboard.recording import EventRecorder, RecordingError, load_recording
from hydra.dashboard.server import Dashboard, create_replay_app


class FakeWebSocket:
    """A stand-in WebSocket that records what was sent to it."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    async def accept(self) -> None:
        return None

    async def send_json(self, payload: dict[str, Any]) -> None:
        self.sent.append(payload)


async def test_record_broadcasts_to_connected_clients() -> None:
    dashboard = Dashboard()
    client = FakeWebSocket()
    await dashboard.connect(client)  # type: ignore[arg-type]

    await dashboard.record(Event(kind="head.finding", message="high: broken access"))

    assert len(client.sent) == 1
    assert client.sent[0]["kind"] == "head.finding"


async def test_connect_replays_buffered_events() -> None:
    dashboard = Dashboard()
    await dashboard.record(Event(kind="run.started", message="starting"))
    await dashboard.record(Event(kind="scope.ok", message="authorized"))

    late = FakeWebSocket()
    await dashboard.connect(late)  # type: ignore[arg-type]

    kinds = [payload["kind"] for payload in late.sent]
    assert kinds == ["run.started", "scope.ok"]


async def test_coverage_follows_the_end_of_a_run() -> None:
    dashboard = Dashboard()
    client = FakeWebSocket()
    await dashboard.connect(client)  # type: ignore[arg-type]

    await dashboard.record(Event(kind="run.done", message="finished"))

    assert [payload["kind"] for payload in client.sent] == ["run.done", "run.coverage"]
    assert client.sent[1]["data"]["classes"]


def test_recording_round_trips_every_event(tmp_path: Path) -> None:
    path = tmp_path / "reports" / "events.jsonl"
    events = [
        Event(kind="run.started", message="starting"),
        Event(kind="head.finding", message="דליפה\u2028<b>", data={"head": "auth"}),
    ]
    recorder = EventRecorder(path)
    for event in events:
        recorder(event)

    assert load_recording(path) == events


@pytest.mark.parametrize("content", ["", "not json", '{"kind": "run.done"}'])
def test_broken_recording_is_refused(tmp_path: Path, content: str) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(RecordingError):
        load_recording(path)


def test_replay_shows_the_recorded_run_and_says_it_is_a_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(server, "_START_DELAY", 0)
    recorded = [
        Event(kind="run.started", message="starting", timestamp=100.0),
        Event(kind="run.done", message="finished", timestamp=100.0),
    ]

    with TestClient(create_replay_app(recorded)) as client, client.websocket_connect("/ws") as page:
        kinds = [page.receive_json()["kind"] for _ in range(4)]

    assert kinds == ["run.replay", "run.started", "run.done", "run.coverage"]
