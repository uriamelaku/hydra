"""Tests for hydra.llm.structured_call.complete_structured."""

from __future__ import annotations

from typing import Any

from hydra.core.events import Event, EventBus
from hydra.llm.client import LLMClient
from hydra.llm.structured_call import complete_structured

_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"age": {"type": "integer"}},
    "required": ["age"],
}


class _ScriptedClient(LLMClient):
    """Returns each response in order, one per call, ignoring the prompt."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = responses
        self.calls: list[str] = []

    async def complete(self, *, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(user)
        return self._responses[len(self.calls) - 1]


async def test_returns_first_valid_response_without_retry() -> None:
    llm = _ScriptedClient([{"age": 30}])
    bus = EventBus()

    response = await complete_structured(
        llm, system="s", user="u", schema=_SCHEMA, bus=bus, warning_kind="w"
    )

    assert response == {"age": 30}
    assert len(llm.calls) == 1


async def test_self_corrects_after_invalid_first_response() -> None:
    llm = _ScriptedClient([{"age": "30"}, {"age": 30}])
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)

    response = await complete_structured(
        llm, system="s", user="u", schema=_SCHEMA, bus=bus, warning_kind="w"
    )

    assert response == {"age": 30}
    assert len(llm.calls) == 2
    # The retry's prompt carries the original request plus the validation error.
    assert "u" in llm.calls[1]
    assert "age" in llm.calls[1]
    assert events == []  # no warning: it corrected itself


async def test_emits_warning_with_last_response_after_exhausting_attempts() -> None:
    llm = _ScriptedClient([{"age": "x"}, {"age": "y"}, {"age": "z"}])
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)

    response = await complete_structured(
        llm, system="s", user="u", schema=_SCHEMA, bus=bus, warning_kind="w", head="demo"
    )

    assert response == {"age": "z"}
    assert len(llm.calls) == 3
    assert len(events) == 1
    assert events[0].kind == "w"
    assert events[0].data["head"] == "demo"
