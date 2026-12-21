"""Tests for the dashboard broadcaster: buffering, replay and broadcast."""

from __future__ import annotations

from typing import Any

from hydra.core.events import Event
from hydra.dashboard.server import Dashboard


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
