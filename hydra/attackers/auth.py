"""The authentication & access-control head.

It asks the model, given what recon found, to propose concrete authentication
and broken-access-control issues worth testing on the target. Each proposal
becomes an unverified Finding; the verifier confirms or drops it later.
"""

from __future__ import annotations

from typing import Any

import httpx

from hydra.attackers.base import Attacker
from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Severity, Target
from hydra.llm.client import LLMClient
from hydra.recon.result import ReconResult

# The JSON shape we ask the model to return. One object with a list of findings.
_SCHEMA: dict[str, Any] = {
    "findings": [
        {
            "title": "string",
            "severity": "info|low|medium|high|critical",
            "evidence": "string",
            "proof": "string",
            "recommendation": "string",
            "standard": "string",
            "check": {
                "method": "GET|POST|...",
                "path": "/path to request",
                "expect_status": "int, optional",
                "expect_contains": "string the response body should contain, optional",
            },
        }
    ]
}

_SYSTEM = (
    "You are a careful web application security tester. You focus only on "
    "authentication and broken access control. You propose issues to test, each "
    "with concrete evidence and a reproducible proof. You never invent results."
)


class AuthAttacker(Attacker):
    """Head specialized in authentication and broken access control."""

    name = "auth"

    def applies_to(self, recon: ReconResult) -> bool:
        """Apply whenever the target was reachable; access control is broad."""

        return recon.fingerprint.reachable

    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Ask the model for access-control issues and return them unverified."""

        await bus.emit("head.started", f"[{self.name}] probing access control", head=self.name)

        response = await llm.complete(
            system=_SYSTEM,
            user=self._prompt(target, recon),
            schema=_SCHEMA,
        )

        findings = [
            self._to_finding(item, index)
            for index, item in enumerate(response.get("findings", []), start=1)
        ]
        for finding in findings:
            await bus.emit(
                "head.finding",
                f"[{self.name}] {finding.severity}: {finding.title}",
                head=self.name,
                finding_id=finding.id,
                severity=finding.severity,
            )

        await bus.emit(
            "head.done",
            f"[{self.name}] proposed {len(findings)} finding(s)",
            head=self.name,
            count=len(findings),
        )
        return findings

    def _prompt(self, target: Target, recon: ReconResult) -> str:
        """Build the user prompt from recon results."""

        paths = ", ".join(recon.paths) or "none discovered"
        return (
            f"Target: {target.location}\n"
            f"Discovered paths: {paths}\n"
            "Propose authentication and broken access control issues to test."
        )

    def _to_finding(self, item: dict[str, Any], index: int) -> Finding:
        """Convert one raw model item into an unverified Finding."""

        return Finding(
            id=f"{self.name}-{index}",
            title=str(item.get("title", "untitled")),
            severity=_severity(item.get("severity")),
            head=self.name,
            evidence=str(item.get("evidence", "")),
            proof=str(item.get("proof", "")),
            recommendation=str(item.get("recommendation", "")),
            standard=str(item.get("standard", "")),
            check=_parse_check(item.get("check")),
            verified=False,
        )


def _severity(value: Any) -> Severity:
    """Parse a severity string, defaulting to MEDIUM when unknown."""

    try:
        return Severity(str(value).lower())
    except ValueError:
        return Severity.MEDIUM


def _parse_check(raw: Any) -> ProofCheck | None:
    """Build a ProofCheck from a raw model item, or None if absent or invalid."""

    if not isinstance(raw, dict) or "path" not in raw:
        return None
    return ProofCheck(
        method=str(raw.get("method", "GET")).upper(),
        path=str(raw["path"]),
        expect_status=_as_int(raw.get("expect_status")),
        expect_contains=_as_str_or_none(raw.get("expect_contains")),
    )


def _as_int(value: Any) -> int | None:
    """Coerce a value to int, or None when it is missing or not a number."""

    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str_or_none(value: Any) -> str | None:
    """Return a non-empty string or None."""

    text = str(value) if value is not None else ""
    return text or None
