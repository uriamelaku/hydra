"""The OpenAI implementation of LLMClient.

This is the only place in the codebase that imports `openai`. It asks the model
for JSON and validates that the response parses, failing loudly otherwise. A
transient API failure (a timeout, a rate limit, a flaky connection) is retried
with backoff; a permanent failure (bad key, bad request) is not, since retrying
it can't help.
"""

from __future__ import annotations

import json
from typing import Any

from openai import (
    APIConnectionError,
    APITimeoutError,
    AsyncOpenAI,
    InternalServerError,
    RateLimitError,
)

from hydra.llm.client import LLMClient
from hydra.llm.retry import with_retry
from hydra.llm.usage import UsageRecord, UsageTracker

# How long to wait for one completion before giving up.
_REQUEST_TIMEOUT_SECONDS = 30.0

# How many times to try a request that fails with a transient error.
_MAX_ATTEMPTS = 3

# Sampling temperature. 0 makes a run as reproducible as the API allows, so the
# same target yields the same findings instead of a different set each run —
# which matters for a tool whose output is a security report, not prose.
_DEFAULT_TEMPERATURE = 0.0

# Failures worth retrying: the connection or the model itself is flaky, not
# our request. A bad key or a malformed request (not in this tuple) retrying
# can't fix, so those propagate immediately instead.
_TRANSIENT_ERRORS = (APIConnectionError, APITimeoutError, RateLimitError, InternalServerError)


class LLMRequestError(Exception):
    """Raised when every retry attempt at calling the model has failed."""


class OpenAIClient(LLMClient):
    """Talk to the OpenAI API and return structured JSON."""

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        timeout_seconds: float = _REQUEST_TIMEOUT_SECONDS,
        temperature: float = _DEFAULT_TEMPERATURE,
        usage_tracker: UsageTracker | None = None,
    ) -> None:
        if not api_key:
            raise ValueError("OPENAI_API_KEY is required to use the OpenAI model")

        self._model = model
        self._temperature = temperature
        self._usage_tracker = usage_tracker
        self._client = AsyncOpenAI(api_key=api_key, timeout=timeout_seconds)

    async def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Run one completion in JSON mode and return the parsed object."""

        try:
            content = await self._request(system, user, schema)
        except _TRANSIENT_ERRORS as error:
            raise LLMRequestError(
                f"model request failed after {_MAX_ATTEMPTS} attempts: {error}"
            ) from error
        return _parse_json(content)

    @with_retry(max_attempts=_MAX_ATTEMPTS, retryable_exceptions=_TRANSIENT_ERRORS)
    async def _request(self, system: str, user: str, schema: dict[str, Any]) -> str:
        """Call the API once; the decorator retries transient failures."""

        response = await self._client.chat.completions.create(
            model=self._model,
            response_format={"type": "json_object"},
            temperature=self._temperature,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": _with_schema(user, schema)},
            ],
        )
        if self._usage_tracker is not None and response.usage is not None:
            self._usage_tracker.record(
                UsageRecord(
                    "openai",
                    self._model,
                    response.usage.prompt_tokens,
                    response.usage.completion_tokens,
                )
            )
        return response.choices[0].message.content or "{}"


def _with_schema(user: str, schema: dict[str, Any]) -> str:
    """Append the expected JSON schema to the user prompt."""

    return f"{user}\n\nReturn JSON matching this schema:\n{json.dumps(schema)}"


def _parse_json(content: str) -> dict[str, Any]:
    """Parse the model's JSON response, failing loudly if it is not an object."""

    parsed = json.loads(content)
    if not isinstance(parsed, dict):
        raise ValueError("model did not return a JSON object")
    return parsed
