"""The Anthropic implementation of LLMClient.

This is the second concrete model behind `LLMClient`, proving out golden rule
#2: swapping the model is a one-line change in `build_client`, never a touch
to attack code. Same shape as `OpenAIClient` — ask for JSON, retry only
transient failures, fail loudly on a malformed response — because attack
heads and the chainer depend on `LLMClient` alone and must see no difference
between providers.
"""

from __future__ import annotations

import json
from typing import Any

from anthropic import (
    APIConnectionError,
    APITimeoutError,
    AsyncAnthropic,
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

# The default response budget; a finding list rarely needs more.
_MAX_OUTPUT_TOKENS = 4096

_TRANSIENT_ERRORS = (APIConnectionError, APITimeoutError, RateLimitError, InternalServerError)


class LLMRequestError(Exception):
    """Raised when every retry attempt at calling the model has failed."""


class AnthropicClient(LLMClient):
    """Talk to the Anthropic API and return structured JSON."""

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        timeout_seconds: float = _REQUEST_TIMEOUT_SECONDS,
        max_output_tokens: int = _MAX_OUTPUT_TOKENS,
        usage_tracker: UsageTracker | None = None,
    ) -> None:
        if not api_key:
            raise ValueError("ANTHROPIC_API_KEY is required to use the Anthropic model")

        self._model = model
        self._max_output_tokens = max_output_tokens
        self._usage_tracker = usage_tracker
        self._client = AsyncAnthropic(api_key=api_key, timeout=timeout_seconds, max_retries=0)

    async def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Run one completion and return the parsed JSON object.

        Anthropic has no JSON-mode response format, so the instruction to
        answer with JSON only, matching `schema`, is folded into the system
        prompt instead of a request parameter.
        """

        try:
            content = await self._request(_with_json_instruction(system, schema), user)
        except _TRANSIENT_ERRORS as error:
            raise LLMRequestError(
                f"model request failed after {_MAX_ATTEMPTS} attempts: {error}"
            ) from error
        return _parse_json(content)

    @with_retry(max_attempts=_MAX_ATTEMPTS, retryable_exceptions=_TRANSIENT_ERRORS)
    async def _request(self, system: str, user: str) -> str:
        """Call the API once; the decorator retries transient failures."""

        response = await self._client.messages.create(
            model=self._model,
            max_tokens=self._max_output_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        if self._usage_tracker is not None:
            self._usage_tracker.record(
                UsageRecord(
                    "anthropic",
                    self._model,
                    response.usage.input_tokens,
                    response.usage.output_tokens,
                )
            )
        return "".join(block.text for block in response.content if block.type == "text")

    async def close(self) -> None:
        """Release the underlying HTTP connection pool."""

        await self._client.close()


def _with_json_instruction(system: str, schema: dict[str, Any]) -> str:
    """Append the JSON-only instruction and schema to the system prompt."""

    return (
        f"{system}\n\nRespond with only a JSON object, no Markdown, matching this "
        f"schema:\n{json.dumps(schema)}"
    )


def _parse_json(content: str) -> dict[str, Any]:
    """Parse the model's JSON response, failing loudly if it is not an object."""

    parsed = json.loads(content)
    if not isinstance(parsed, dict):
        raise ValueError("model did not return a JSON object")
    return parsed
