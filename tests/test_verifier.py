"""Tests for the verifier, using a mock HTTP transport (no real server)."""

from __future__ import annotations

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Severity, Target, TargetKind
from hydra.verify import Verifier

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


def _finding(check: ProofCheck | None) -> Finding:
    return Finding(
        id="auth-1",
        title="Broken access control",
        severity=Severity.HIGH,
        head="auth",
        evidence="",
        proof="",
        check=check,
    )


def _client(handler) -> httpx.AsyncClient:  # type: ignore[no-untyped-def]
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_finding_is_kept_when_check_reproduces() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="user2@demo")

    check = ProofCheck(
        method="GET", path="/api/users/2", expect_status=200, expect_contains="user2@demo"
    )
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert len(kept) == 1
    assert kept[0].verified is True


async def test_finding_is_dropped_when_check_fails() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    check = ProofCheck(method="GET", path="/api/users/2", expect_status=200)
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert kept == []


async def test_finding_without_check_is_dropped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="anything")

    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(None)], client)

    assert kept == []
