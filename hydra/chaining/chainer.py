"""The chainer — compose single findings into realistic attack chains.

A lone finding is one weakness; an attacker combines them. The chainer asks the
model to link verified findings into ordered chains with a short narrative, then
maps the referenced ids back to real findings. It never invents a finding: a
chain can only reference findings that were already verified. Anything unverified
is discarded on entry, so a false alarm can never be dressed up as an attack.
"""

from __future__ import annotations

from typing import Any

from hydra.core.events import EventBus
from hydra.core.models import Chain, Finding, severity_rank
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
        """Return attack chains built from the verified findings, ignoring the rest."""

        findings = [finding for finding in findings if finding.verified]
        if len(findings) < 2:
            await self._bus.emit("chain.skipped", "need at least two verified findings to chain")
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
        raw_chains = [
            chain
            for raw in _chains_list(response)
            if (chain := self._build_chain(raw, by_id)) is not None
        ]
        chains = _rank_and_dedupe(raw_chains)
        for chain in chains:
            await self._bus.emit(
                "chain.found",
                f"chain of {len(chain.findings)} ({severity_score(chain)} pts): {chain.narrative}",
                size=len(chain.findings),
                severity_score=severity_score(chain),
            )

        await self._bus.emit("chain.done", f"built {len(chains)} chain(s)", count=len(chains))
        return chains

    def _prompt(self, findings: list[Finding]) -> str:
        """List the verified findings, with enough context to judge real chains.

        Severity and a short evidence snippet are included alongside the
        title — a model asked to link findings by title alone has nothing
        to reason over except wording; what makes two findings chain into a
        real attack is what each one actually lets an attacker do.
        """

        lines = [
            f"{finding.id} [{finding.severity}]: {finding.title} — {_truncate(finding.evidence)}"
            for finding in findings
        ]
        listing = "\n".join(lines)
        return (
            f"Verified findings:\n{listing}\n\n"
            "Combine them into realistic attack chains: a chain should show how "
            "one finding gives an attacker what they need to reach another, not "
            "just that both exist."
        )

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


def severity_score(chain: Chain) -> int:
    """Rank a chain by the combined severity of its members, highest first.

    A chain of two critical findings is a worse attack than one spanning two
    informational findings, so this is what "richer" chaining ranks on —
    not just how many findings a chain happens to touch.
    """

    return sum(severity_rank(finding.severity) for finding in chain.findings)


def _rank_and_dedupe(chains: list[Chain]) -> list[Chain]:
    """Sort by severity_score descending, dropping a chain with the same
    finding set as one already kept — a model asked for "chains" can propose
    the same combination worded two different ways.
    """

    seen: set[frozenset[str]] = set()
    kept: list[Chain] = []
    for chain in sorted(chains, key=severity_score, reverse=True):
        key = frozenset(finding.id for finding in chain.findings)
        if key in seen:
            continue
        seen.add(key)
        kept.append(chain)
    return kept


def _truncate(text: str, limit: int = 160) -> str:
    """Shorten evidence to a one-line hint; the full text is in the report."""

    collapsed = " ".join(text.split())
    return collapsed if len(collapsed) <= limit else f"{collapsed[: limit - 1]}…"
