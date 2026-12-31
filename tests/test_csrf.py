"""Tests that the CSRF head reports only requests another site could forge."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from hydra.attackers.csrf import CSRFAttacker
from hydra.core.events import Event, EventBus
from hydra.core.models import Finding, Target, TargetKind
from hydra.llm.mock_client import MockClient
from hydra.recon.api_schema import ApiEndpoint, EndpointInput
from hydra.recon.fingerprint import Fingerprint
from hydra.recon.result import ReconResult

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


async def _run_head(
    headers: dict[str, str] | None = None,
    documented_header: str | None = None,
    bus: EventBus | None = None,
) -> list[Finding]:
    """Run the head on one proposed POST, optionally against a documented endpoint."""

    check: dict[str, Any] = {"method": "POST", "path": "/api/orders/7?qty=1", "expect_status": 200}
    if headers is not None:
        check["headers"] = headers
    proposal = {
        "title": "Order change accepted with no CSRF token",
        "severity": "medium",
        "evidence": "e",
        "proof": "p",
        "check": check,
    }
    inputs = (EndpointInput(documented_header, "header"),) if documented_header else ()
    recon = ReconResult(
        fingerprint=Fingerprint(reachable=True),
        endpoints=[ApiEndpoint("POST", "/api/orders/{order_id}", inputs)],
    )
    llm = MockClient({"csrf issues": {"findings": [proposal]}})
    async with httpx.AsyncClient() as client:
        return await CSRFAttacker().run(_TARGET, recon, bus or EventBus(), llm, client)


@pytest.mark.parametrize(
    "headers",
    [
        {"Authorization": "Bearer abc"},
        {"authorization": "Basic abc"},
        {"X-API-Key": "abc"},
        {"Cookie": "session=abc", "Authorization": "Bearer abc"},
    ],
    ids=["bearer", "basic", "custom-header", "cookie-and-bearer"],
)
async def test_request_with_unforgeable_header_is_not_reported(headers: dict[str, str]) -> None:
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)

    assert await _run_head(headers=headers, bus=bus) == []
    assert "head.finding_dropped" in [event.kind for event in events]


@pytest.mark.parametrize(
    "headers",
    [None, {"Cookie": "session=abc"}, {"Content-Type": "text/plain", "Cookie": "session=abc"}],
    ids=["no-headers", "cookie", "cookie-and-content-type"],
)
async def test_request_a_browser_can_forge_is_reported(headers: dict[str, str] | None) -> None:
    assert len(await _run_head(headers=headers)) == 1


@pytest.mark.parametrize("name", ["Authorization", "X-Auth-Token", "X-API-Key"])
async def test_endpoint_documented_as_header_authenticated_is_not_reported(name: str) -> None:
    assert await _run_head(documented_header=name) == []


@pytest.mark.parametrize("name", ["X-CSRF-Token", "X-Request-ID"])
async def test_documented_header_that_is_not_a_credential_does_not_hide_csrf(name: str) -> None:
    assert len(await _run_head(documented_header=name)) == 1
