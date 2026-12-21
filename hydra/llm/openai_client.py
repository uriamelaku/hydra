"""The OpenAI implementation of LLMClient.

This is the only place in the codebase that imports `openai`. It asks the model
for JSON and validates that the response parses, failing loudly otherwise.
"""

from __future__ import annotations

import json
from typing import Any

from hydra.llm.client import LLMClient


class OpenAIClient(LLMClient):
    """Talk to the OpenAI API and return structured JSON."""

    def __init__(self, *, model: str, api_key: str) -> None:
        if not api_key:
            raise ValueError("OPENAI_API_KEY is required to use the OpenAI model")

        # Imported here so the dependency is only needed when this layer is used.
        from openai import AsyncOpenAI

        self._model = model
        self._client = AsyncOpenAI(api_key=api_key)

    async def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Run one completion in JSON mode and return the parsed object."""

        response = await self._client.chat.completions.create(
            model=self._model,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": _with_schema(user, schema)},
            ],
        )
        content = response.choices[0].message.content or "{}"
        return _parse_json(content)


def _with_schema(user: str, schema: dict[str, Any]) -> str:
    """Append the expected JSON schema to the user prompt."""

    return f"{user}\n\nReturn JSON matching this schema:\n{json.dumps(schema)}"


def _parse_json(content: str) -> dict[str, Any]:
    """Parse the model's JSON response, failing loudly if it is not an object."""

    parsed = json.loads(content)
    if not isinstance(parsed, dict):
        raise ValueError("model did not return a JSON object")
    return parsed
