"""The verifier — Hydra's defense against hallucinated findings.

Each finding carries a machine-checkable proof (a ProofCheck). The verifier
re-runs that check against the target and keeps the finding only if it
reproduces. A finding without a check, or whose check fails, is dropped.
"""

from __future__ import annotations

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Target


class Verifier:
    """Re-runs each finding's proof and returns only the reproducible ones."""

    def __init__(self, bus: EventBus) -> None:
        self._bus = bus

    async def verify(
        self, target: Target, findings: list[Finding], client: httpx.AsyncClient
    ) -> list[Finding]:
        """Return the findings that reproduced, marking each one verified."""

        await self._bus.emit("verify.started", f"verifying {len(findings)} finding(s)")
        kept: list[Finding] = []
        for finding in findings:
            if await self._reproduces(target, finding, client):
                finding.verified = True
                kept.append(finding)
                await self._bus.emit(
                    "verify.kept", f"reproduced: {finding.title}", finding_id=finding.id
                )
            else:
                await self._bus.emit(
                    "verify.dropped", f"could not reproduce: {finding.title}", finding_id=finding.id
                )

        await self._bus.emit(
            "verify.done",
            f"kept {len(kept)} of {len(findings)} finding(s)",
            kept=len(kept),
            total=len(findings),
        )
        return kept

    async def _reproduces(
        self, target: Target, finding: Finding, client: httpx.AsyncClient
    ) -> bool:
        """Run the finding's check and report whether it matched expectations."""

        check = finding.check
        if check is None:
            return False
        try:
            response = await client.request(
                check.method,
                target.location.rstrip("/") + check.path,
                headers=check.headers,
                json=check.json_body,
            )
        except httpx.HTTPError:
            return False
        return _matches(check, response)


def _matches(check: ProofCheck, response: httpx.Response) -> bool:
    """True if the response satisfies the check's expectations."""

    if check.expect_status is not None and response.status_code != check.expect_status:
        return False
    if check.expect_contains is not None and check.expect_contains not in response.text:
        return False
    return True
