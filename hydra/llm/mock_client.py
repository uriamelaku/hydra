"""A scripted LLMClient for development, demos and tests.

It returns canned answers without calling any API, so the whole pipeline and
both UIs can run with zero cost. Each prompt is matched to a response by a
simple keyword, and anything unmatched returns an empty object.
"""

from __future__ import annotations

from typing import Any

from hydra.llm.client import LLMClient


class MockClient(LLMClient):
    """Return pre-scripted structured responses, no network, no cost."""

    def __init__(self, scripts: dict[str, dict[str, Any]] | None = None) -> None:
        # Maps a keyword that appears in the user prompt to a canned response.
        self._scripts: dict[str, dict[str, Any]] = scripts or {}

    async def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Return the first scripted response whose keyword is in the prompt."""

        for keyword, response in self._scripts.items():
            if keyword.lower() in user.lower():
                return response
        return {}
