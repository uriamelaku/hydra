"""The event bus.

Every stage of a run emits Events describing what just happened. The UI layers
(terminal view, web dashboard) subscribe to the bus and render events. Logic
never talks to a UI directly; it only publishes events. This keeps the attack
logic and the presentation completely separate.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from hydra.core.models import new_timestamp

# A subscriber may be a plain function or an async function.
Subscriber = Callable[["Event"], Awaitable[None] | None]


@dataclass(frozen=True, slots=True)
class Event:
    """Something that happened during a run, in a form the UI can render.

    `kind` is a dotted name like "recon.started" or "head.finding". `message`
    is a short human-readable line. `data` carries structured extras.
    """

    kind: str
    message: str
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=new_timestamp)


class EventBus:
    """A tiny publish/subscribe hub shared across one run."""

    def __init__(self) -> None:
        self._subscribers: list[Subscriber] = []

    def subscribe(self, subscriber: Subscriber) -> None:
        """Register a subscriber to receive every published event."""

        self._subscribers.append(subscriber)

    async def publish(self, event: Event) -> None:
        """Deliver an event to all subscribers, awaiting any async ones."""

        for subscriber in self._subscribers:
            result = subscriber(event)
            if inspect.isawaitable(result):
                await result

    async def emit(self, kind: str, message: str, **data: Any) -> None:
        """Convenience: build an Event and publish it in one call."""

        await self.publish(Event(kind=kind, message=message, data=data))
