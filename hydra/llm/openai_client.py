"""The OpenAI implementation of LLMClient.

This is the only place in the codebase that imports `openai`. It asks the model
for JSON and validates that the response parses, failing loudly otherwise. A
transient API failure (a timeout, a rate limit, a flaky connection) is retried
with backoff; a permanent failure (bad key, bad request) is not, since retrying
it can't help.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from hydra.llm.client import LLMClient

# How long to wait for one completion before giving up.
_REQUEST_TIMEOUT_SECONDS = 30.0

# How many times to try a request that fails with a transient error.
_MAX_ATTEMPTS = 3


class LLMRequestError(Exception):
    """Raised when every retry attempt at calling the model has failed."""


class OpenAIClient(LLMClient):
    """Talk to the OpenAI API and return structured JSON."""

    def __init__(
        self, *, model: str, api_key: str, timeout_seconds: float = _REQUEST_TIMEOUT_SECONDS
    ) -> None:
        if not api_key:
            raise ValueError("OPENAI_API_KEY is required to use the OpenAI model")

        # Imported here so the dependency is only needed when this layer is used.
        from openai import AsyncOpenAI

        self._model = model
        self._client = AsyncOpenAI(api_key=api_key, timeout=timeout_seconds)

    async def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Run one completion in JSON mode and return the parsed object."""

        content = await self._request_with_retry(system, user, schema)
        return _parse_json(content)

    async def _request_with_retry(self, system: str, user: str, schema: dict[str, Any]) -> str:
        """Call the API, retrying transient failures with exponential backoff."""

        from openai import (
            APIConnectionError,
            APITimeoutError,
            InternalServerError,
            RateLimitError,
        )

        transient_errors = (
            APIConnectionError,
            APITimeoutError,
            RateLimitError,
            InternalServerError,
        )

        last_error: Exception | None = None
        for attempt in range(_MAX_ATTEMPTS):
            try:
                response = await self._client.chat.completions.create(
                    model=self._model,
                    response_format={"type": "json_object"},
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": _with_schema(user, schema)},
                    ],
                )
                return response.choices[0].message.content or "{}"
            except transient_errors as error:
                last_error = error
                if attempt < _MAX_ATTEMPTS - 1:
                    await asyncio.sleep(2**attempt)

        raise LLMRequestError(
            f"model request failed after {_MAX_ATTEMPTS} attempts: {last_error}"
        ) from last_error


def _with_schema(user: str, schema: dict[str, Any]) -> str:
    """Append the expected JSON schema to the user prompt."""

    return f"{user}\n\nReturn JSON matching this schema:\n{json.dumps(schema)}"


def _parse_json(content: str) -> dict[str, Any]:
    """Parse the model's JSON response, failing loudly if it is not an object."""

    parsed = json.loads(content)
    if not isinstance(parsed, dict):
        raise ValueError("model did not return a JSON object")
    return parsed
