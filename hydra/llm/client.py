"""The abstract LLM interface every model layer implements.

Attack and recon code depends only on this interface, never on a concrete
provider. That is what makes the model swappable in one line of config.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class LLMClient(ABC):
    """A model that returns structured JSON for a prompt.

    `complete` always returns a dict shaped by `schema`; callers never parse
    free text. This keeps model output reliable across the codebase.
    """

    @abstractmethod
    async def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
    ) -> dict[str, Any]:
        """Run one completion and return a dict matching `schema`."""
