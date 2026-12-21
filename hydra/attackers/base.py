"""The base class every attack head inherits.

A head is specialized in one class of weakness. It decides whether it applies to
a target (given recon), then probes and returns findings. Findings come back
unverified; the verifier confirms them later.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Finding, Target
from hydra.llm.client import LLMClient
from hydra.recon.result import ReconResult


class Attacker(ABC):
    """One head of the Hydra: a specialized attack module."""

    #: Short, stable name used in events and on findings (e.g. "auth").
    name: str = "attacker"

    @abstractmethod
    def applies_to(self, recon: ReconResult) -> bool:
        """Return True if this head is worth running against the target."""

    @abstractmethod
    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Probe the target and return the findings this head produced."""
