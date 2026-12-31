"""Ask the model for structured output, retrying with validation feedback.

`schema_validator.validate` only reports where a response drifted from its
schema. This module uses that report to let the model correct itself: on a
mismatch, the validation errors are appended to the prompt and the model gets
another attempt to return the full object again. If every attempt still fails,
one event is emitted with the final errors — `attackers/base.py` and
`chaining/chainer.py` already coerce each field defensively, so a response
that never validates is a visibility problem, not a reason to crash the run.
"""

from __future__ import annotations

from typing import Any

from hydra.core.events import EventBus
from hydra.llm.client import LLMClient
from hydra.llm.schema_validator import validate

# How many total calls a single structured request gets, including the first.
_MAX_ATTEMPTS = 3


async def complete_structured(
    llm: LLMClient,
    *,
    system: str,
    user: str,
    schema: dict[str, Any],
    bus: EventBus,
    warning_kind: str,
    max_attempts: int = _MAX_ATTEMPTS,
    **warning_data: Any,
) -> dict[str, Any]:
    """Return the model's response, retrying with feedback while it is invalid.

    `warning_kind` is the event emitted (e.g. "head.schema_warning") only if
    every attempt still fails; `warning_data` is merged into that event's data
    (e.g. `head=self.name`). Returns the last response regardless, so the
    caller's own defensive coercion is still the final safety net.
    """

    message = user
    errors: list[str] = []
    response: dict[str, Any] = {}
    for attempt in range(max_attempts):
        response = await llm.complete(system=system, user=message, schema=schema)
        errors = validate(response, schema)
        if not errors:
            return response
        if attempt + 1 < max_attempts:
            feedback = "\n".join(f"- {error}" for error in errors)
            message = (
                f"{user}\n\nYour last answer did not match the schema. Fix these "
                f"problems and return the full JSON object again:\n{feedback}"
            )

    await bus.emit(
        warning_kind,
        f"response still did not match schema after {max_attempts} attempt(s): {'; '.join(errors)}",
        errors=errors,
        **warning_data,
    )
    return response
