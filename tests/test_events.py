"""Tests for the event bus: delivery to sync and async subscribers."""

from __future__ import annotations

from hydra.core.events import Event, EventBus


async def test_sync_subscriber_receives_events() -> None:
    received: list[Event] = []
    bus = EventBus()
    bus.subscribe(received.append)

    await bus.emit("run.started", "hello", count=1)

    assert len(received) == 1
    assert received[0].kind == "run.started"
    assert received[0].data == {"count": 1}


async def test_async_subscriber_is_awaited() -> None:
    received: list[str] = []
    bus = EventBus()

    async def subscriber(event: Event) -> None:
        received.append(event.message)

    bus.subscribe(subscriber)
    await bus.emit("recon.done", "mapped")

    assert received == ["mapped"]
