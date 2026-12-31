"""The verifier — Hydra's defense against hallucinated findings.

Each finding carries a machine-checkable proof (a Check: either a ProofCheck
for HTTP targets or a FileCheck for source-directory targets). The verifier
re-runs that check and keeps the finding only if it reproduces. A finding
without a check, whose check states no expected result, or whose check fails,
is dropped.
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx

from hydra.core.events import EventBus
from hydra.core.models import ApkCheck, FileCheck, Finding, ProofCheck, Target
from hydra.core.scope import ScopeError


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
        """Run the finding's check and report whether it still reproduces."""

        check = finding.check
        if check is None:
            return False
        if isinstance(check, FileCheck):
            return _file_still_matches(check)
        if isinstance(check, ApkCheck):
            return _apk_condition_still_holds(check)
        return await self._http_still_matches(target, check, client)

    async def _http_still_matches(
        self, target: Target, check: ProofCheck, client: httpx.AsyncClient
    ) -> bool:
        """Re-run an HTTP proof and report whether the response still matches.

        The path comes from the model, so it can form an invalid URL or one that
        points at another host. Neither is a proof, so the finding is dropped.
        """

        if not _states_expected_result(check):
            return False
        try:
            response = await client.request(
                check.method,
                target.location.rstrip("/") + check.path,
                headers=check.headers,
                json=check.json_body,
            )
        except (httpx.HTTPError, httpx.InvalidURL, ScopeError):
            return False
        return _matches_response(check, response)


def _states_expected_result(check: ProofCheck) -> bool:
    """True if the check expects something concrete, so any response can't satisfy it."""

    expected_texts = (check.expect_contains, check.expect_header_missing)
    return check.expect_status is not None or any(text and text.strip() for text in expected_texts)


def _matches_response(check: ProofCheck, response: httpx.Response) -> bool:
    """True if the response satisfies the check's expectations."""

    if check.expect_status is not None and response.status_code != check.expect_status:
        return False
    if check.expect_contains is not None and check.expect_contains not in response.text:
        return False
    if check.expect_header_missing is not None and check.expect_header_missing in response.headers:
        return False
    return True


def _file_still_matches(check: FileCheck) -> bool:
    """True if the file still exists and its content still matches the pattern."""

    try:
        text = Path(check.file_path).read_text(errors="ignore")
    except OSError:
        return False
    return re.search(check.pattern, text) is not None


def _apk_condition_still_holds(check: ApkCheck) -> bool:
    """Re-parse the APK from scratch and confirm the condition still holds."""

    from hydra.attackers.apk_exposure import condition_holds
    from hydra.recon.apk import inspect_apk_sync

    try:
        recon = inspect_apk_sync(check.apk_path)
    except Exception:
        # A malformed or missing APK simply means the finding no longer reproduces.
        return False
    return condition_holds(recon, check.condition_id)
