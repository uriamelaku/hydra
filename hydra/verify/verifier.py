"""The verifier — Hydra's defense against hallucinated findings.

Each finding carries a machine-checkable proof (a Check: either a ProofCheck
for HTTP targets or a FileCheck for source-directory targets). The verifier
re-runs that check and keeps the finding only if it reproduces. A finding
without a check, whose check states no expected result, or whose check fails,
is dropped.

Reproduced is not the same as vulnerable: a server that answers 401 is doing its
job. So an HTTP proof is also dropped when it shows the server refusing, or when
its only evidence is a status the server gives to a made-up path as well.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

import httpx

from hydra.core.events import EventBus
from hydra.core.models import ApkCheck, FileCheck, Finding, ProofCheck, Target
from hydra.core.scope import ScopeError

# Statuses that mean the server correctly turned the request away.
_REFUSAL_STATUSES = frozenset({httpx.codes.UNAUTHORIZED, httpx.codes.FORBIDDEN})

# Wording of a refusal. "Access denied for user" is excluded: that is a leaked
# MySQL error, which is real evidence.
_REFUSAL_TEXT = re.compile(
    r"\b(unauthori[sz]ed|unauthenticated|forbidden|not (authori[sz]ed|authenticated)"
    r"|(authentication|authori[sz]ation|login) (is )?required"
    r"|access denied(?! for user))\b",
    re.IGNORECASE,
)

# A path segment that names a login page, where refused browsers get redirected.
_LOGIN_PATH = re.compile(r"/(login|log-in|signin|sign-in|sign_in)\b", re.IGNORECASE)

# Headers whose absence from a response says nothing about its hardening: they
# belong to requests, or to the refusal itself.
_AUTH_HEADERS = frozenset({"authorization", "cookie", "www-authenticate"})

# A path no real target serves, used as the control request.
_CONTROL_PATH = "/hydra-control-path-that-does-not-exist"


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
                    "verify.dropped", f"not proven: {finding.title}", finding_id=finding.id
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
        """Re-run an HTTP proof and report whether it still demonstrates a failure.

        The path comes from the model, so it can form an invalid URL or one that
        points at another host. Neither is a proof, so the finding is dropped.
        """

        if not _states_expected_result(check) or _expects_refusal(check):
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
        if not _matches_response(check, response):
            return False
        if _is_refusal(response, check.path) and not _proves_missing_header(check):
            return False
        if _relies_on_status_alone(check):
            return not await self._control_also_matches(target, check, client)
        return True

    async def _control_also_matches(
        self, target: Target, check: ProofCheck, client: httpx.AsyncClient
    ) -> bool:
        """True if a made-up path gets the same status, so the status proves nothing.

        The request body is left out: the control only asks how the server treats
        a wrong request, and must not carry an attack payload anywhere new.
        """

        try:
            response = await client.request(
                check.method,
                target.location.rstrip("/") + _CONTROL_PATH,
                headers=check.headers,
            )
        except (httpx.HTTPError, ScopeError):
            return False
        return response.status_code == check.expect_status


def _states_expected_result(check: ProofCheck) -> bool:
    """True if the check expects something concrete, so any response can't satisfy it."""

    expected_texts = (check.expect_contains, check.expect_header_missing)
    return check.expect_status is not None or any(text and text.strip() for text in expected_texts)


def _expects_refusal(check: ProofCheck) -> bool:
    """True if the proof predicts the server refusing, which is correct behavior."""

    if check.expect_status in _REFUSAL_STATUSES:
        return True
    return _REFUSAL_TEXT.search(check.expect_contains or "") is not None


def _is_refusal(response: httpx.Response, requested_path: str) -> bool:
    """True if the server refused, by status or by redirecting to its login page."""

    if response.status_code in _REFUSAL_STATUSES:
        return True
    was_redirected_to_login = bool(response.history) and _is_login_path(response.url.path)
    return was_redirected_to_login and not _is_login_path(urlparse(requested_path).path)


def _is_login_path(path: str) -> bool:
    """True if the path names a login page."""

    return _LOGIN_PATH.search(path) is not None


def _proves_missing_header(check: ProofCheck) -> bool:
    """True if the proof is an absent hardening header, a flaw even on a refusal page."""

    header = check.expect_header_missing
    return header is not None and header.strip().lower() not in _AUTH_HEADERS


def _relies_on_status_alone(check: ProofCheck) -> bool:
    """True if the status is the proof's only evidence."""

    return check.expect_contains is None and check.expect_header_missing is None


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
