"""The orchestrator — it drives one run from start to finish.

It enforces scope first, then runs recon, and (in later milestones) will wake
the attack heads, chain findings and verify them. It talks to the rest of the
system only through the event bus and the shared models.
"""

from __future__ import annotations

import httpx

from hydra.core.config import Settings
from hydra.core.events import EventBus
from hydra.core.models import Finding, Target
from hydra.core.scope import check_target
from hydra.llm.client import LLMClient
from hydra.recon.fingerprint import fingerprint
from hydra.recon.surface import map_surface

# How long any single HTTP request may take, in seconds.
_REQUEST_TIMEOUT = 10.0


class Orchestrator:
    """Runs the pipeline for one target."""

    def __init__(
        self,
        settings: Settings,
        bus: EventBus,
        llm: LLMClient,
        allow_list: list[str],
    ) -> None:
        self._settings = settings
        self._bus = bus
        self._llm = llm
        self._allow_list = allow_list

    async def run(self, target: Target) -> list[Finding]:
        """Run the full pipeline against one target and return its findings.

        Raises ScopeError (before any network activity) if the target is not
        authorized.
        """

        await self._bus.emit("run.started", f"starting run against {target.location}")

        check_target(target, self._allow_list)
        await self._bus.emit("scope.ok", f"target authorized: {target.location}")

        findings = await self._run_recon_and_attacks(target)

        await self._bus.emit(
            "run.done",
            f"run finished with {len(findings)} finding(s)",
            count=len(findings),
        )
        return findings

    async def _run_recon_and_attacks(self, target: Target) -> list[Finding]:
        """Run recon, then the heads (added in a later milestone)."""

        async with httpx.AsyncClient(timeout=_REQUEST_TIMEOUT, follow_redirects=True) as client:
            await fingerprint(target, self._bus, client)
            await map_surface(target, self._bus, client)

        # Attack heads, chaining and verification are wired in next.
        return []
