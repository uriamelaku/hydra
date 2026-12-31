"""Tests for response sampling and secret redaction, using a mock transport."""

from __future__ import annotations

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target, TargetKind
from hydra.recon.openapi import Endpoint, EndpointParam
from hydra.recon.sample import redact, sample_responses

_TARGET = Target(kind=TargetKind.WEB, location="http://test")


def _client(handler) -> httpx.AsyncClient:  # type: ignore[no-untyped-def]
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_samples_get_endpoints_and_fills_path_templates() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, text="user2@demo")

    endpoints = [
        Endpoint("GET", "/api/users/{user_id}", (EndpointParam("user_id", "path"),)),
    ]
    async with _client(handler) as client:
        samples = await sample_responses(_TARGET, EventBus(), client, endpoints, [])

    assert "/api/users/1" in seen
    assert samples[0].path == "/api/users/1"
    assert "user2@demo" in samples[0].snippet


async def test_state_changing_methods_are_never_sampled() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method != "GET":
            raise AssertionError("sampling must only issue GET requests")
        return httpx.Response(200, text="ok")

    endpoints = [
        Endpoint("POST", "/api/transfer", (EndpointParam("amount", "query"),)),
        Endpoint("GET", "/config.json", ()),
    ]
    async with _client(handler) as client:
        samples = await sample_responses(_TARGET, EventBus(), client, endpoints, [])

    assert [sample.path for sample in samples] == ["/config.json"]


def test_redact_masks_token_literals_but_keeps_prefix() -> None:
    masked = redact('const apiKey = "sk_live_ABC123secret";')
    assert "sk_live_ABC123secret" not in masked
    assert "sk_live_" in masked


def test_redact_masks_secret_named_json_values() -> None:
    masked = redact('{"SECRET_KEY": "do-not-leak", "DEBUG": true}')
    assert "do-not-leak" not in masked
    assert "SECRET_KEY" in masked
    assert "DEBUG" in masked
