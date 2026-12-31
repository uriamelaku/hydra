"""Tests for the deterministic security_headers head."""

from __future__ import annotations

import httpx

from hydra.attackers.security_headers import SecurityHeadersAttacker
from hydra.core.events import EventBus
from hydra.core.models import Severity, Target, TargetKind
from hydra.llm.mock_client import MockClient
from hydra.recon.fingerprint import Fingerprint
from hydra.recon.result import ReconResult

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


def _recon(headers: dict[str, str]) -> ReconResult:
    return ReconResult(fingerprint=Fingerprint(reachable=True, status=200, headers=headers))


async def _run(recon: ReconResult) -> list:
    async with httpx.AsyncClient() as client:
        return await SecurityHeadersAttacker().run(
            _TARGET, recon, EventBus(), MockClient({}), client
        )


def test_does_not_apply_when_target_unreachable() -> None:
    recon = ReconResult(fingerprint=Fingerprint(reachable=False))
    assert SecurityHeadersAttacker().applies_to(recon) is False


def test_applies_when_target_reachable() -> None:
    recon = _recon({})
    assert SecurityHeadersAttacker().applies_to(recon) is True


async def test_flags_every_missing_header_when_none_are_set() -> None:
    findings = await _run(_recon({}))

    assert len(findings) == 6
    assert {f.check.expect_header_missing for f in findings} == {  # type: ignore[union-attr]
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    }


async def test_does_not_flag_headers_that_are_present() -> None:
    headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=63072000",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=()",
    }

    findings = await _run(_recon(headers))

    assert findings == []


async def test_missing_csp_is_reported_as_medium_severity() -> None:
    findings = await _run(_recon({}))

    csp = next(f for f in findings if f.check.expect_header_missing == "content-security-policy")  # type: ignore[union-attr]
    assert csp.severity == Severity.MEDIUM
    assert csp.head == "security_headers"


_ALL_HEADERS = {
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=63072000",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()",
}


async def _run_with_paths(recon: ReconResult, handler) -> list:  # type: ignore[no-untyped-def]
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await SecurityHeadersAttacker().run(
            _TARGET, recon, EventBus(), MockClient({}), client
        )


async def test_flags_a_header_the_root_sends_but_a_subpath_drops() -> None:
    """A header present at the root but missing on /api is caught, unlike the root-only check."""

    recon = ReconResult(
        fingerprint=Fingerprint(reachable=True, status=200, headers=dict(_ALL_HEADERS)),
        paths=["/", "/api"],
    )
    subpath_headers = {
        name: value for name, value in _ALL_HEADERS.items() if name != "x-frame-options"
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=subpath_headers)

    findings = await _run_with_paths(recon, handler)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check.expect_header_missing == "x-frame-options"  # type: ignore[union-attr]
    assert finding.check.path == "/api"  # type: ignore[union-attr]
    assert "/api" in finding.title


async def test_does_not_reflag_a_header_missing_on_the_root_everywhere() -> None:
    """A header absent from the root is reported once, not again per discovered path."""

    recon = ReconResult(
        fingerprint=Fingerprint(reachable=True, status=200, headers={}),
        paths=["/api", "/admin"],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200)

    findings = await _run_with_paths(recon, handler)

    # Only the six root findings; nothing re-flagged on the sub-paths.
    assert len(findings) == 6
    assert all(f.check.path == "/" for f in findings)  # type: ignore[union-attr]
