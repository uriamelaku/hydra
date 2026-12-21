"""The chainer — compose single findings into realistic attack chains.

A lone finding is one weakness; an attacker combines them. The chainer asks the
model to link verified findings into ordered chains with a short narrative, then
maps the referenced ids back to real findings. It never invents a finding: a
chain can only reference findings that were already verified.
"""

from __future__ import annotations

from typing import Any

from hydra.core.events import EventBus
from hydra.core.models import Chain, Finding
from hydra.llm.client import LLMClient
from hydra.llm.prompts import PROMPT_REGISTRY, PromptTemplate
from hydra.llm.structured_call import complete_structured

_PROMPT_VERSION = "v1"

# A real JSON Schema, both sent to the model and used to check its answer.
_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "chains": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "narrative": {"type": "string"},
                    "finding_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["narrative", "finding_ids"],
            },
        }
    },
    "required": ["chains"],
}

_SYSTEM = (
    "You are a security analyst. You combine individual, already-verified "
    "findings into realistic attack chains. You only reference finding ids that "
    "were given to you. Each chain has a short narrative and the ids it uses, in "
    "order. If nothing combines usefully, return no chains."
)


class Chainer:
    """Links verified findings into attack chains using the model."""

    def __init__(self, bus: EventBus) -> None:
        self._bus = bus
        PROMPT_REGISTRY.register(
            "chainer",
            PromptTemplate(
                system=_SYSTEM,
                user="combine verified findings into attack chains",
                version=_PROMPT_VERSION,
            ),
        )

    async def chain(self, findings: list[Finding], llm: LLMClient) -> list[Chain]:
        """Return attack chains built from the verified findings."""

        if len(findings) < 2:
            await self._bus.emit("chain.skipped", "need at least two findings to chain")
            return []

        await self._bus.emit("chain.started", f"chaining {len(findings)} finding(s)")
        response = await complete_structured(
            llm,
            system=_SYSTEM,
            user=self._prompt(findings),
            schema=_SCHEMA,
            bus=self._bus,
            warning_kind="chain.schema_warning",
        )

        by_id = {finding.id: finding for finding in findings}
        chains = [
            chain
            for raw in _chains_list(response)
            if (chain := self._build_chain(raw, by_id)) is not None
        ]
        for chain in chains:
            await self._bus.emit(
                "chain.found",
                f"chain of {len(chain.findings)}: {chain.narrative}",
                size=len(chain.findings),
            )

        await self._bus.emit("chain.done", f"built {len(chains)} chain(s)", count=len(chains))
        return chains

    def _prompt(self, findings: list[Finding]) -> str:
        """List the verified findings so the model can reference them by id."""

        lines = [f"{finding.id}: {finding.title}" for finding in findings]
        listing = "\n".join(lines)
        return f"Verified findings:\n{listing}\n\nCombine them into attack chains."

    def _build_chain(self, raw: Any, by_id: dict[str, Finding]) -> Chain | None:
        """Build a Chain from a raw item, keeping only known finding ids."""

        if not isinstance(raw, dict):
            return None
        members = [by_id[fid] for fid in raw.get("finding_ids", []) if fid in by_id]
        if len(members) < 2:
            return None
        return Chain(narrative=str(raw.get("narrative", "")), findings=members)


def _chains_list(response: dict[str, Any]) -> list[Any]:
    """Return response["chains"] as a list, tolerating a missing or null key.

    `.get(key, default)` only applies the default when the key is absent; a
    real model sometimes answers `{"chains": null}` explicitly, which would
    otherwise make `for raw in response.get("chains", [])` raise TypeError.
    """

    value = response.get("chains")
    return value if isinstance(value, list) else []
