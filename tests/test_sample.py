"""Tests for response sampling and secret redaction, using a mock transport."""

from __future__ import annotations

import httpx

from hydra.core.events import EventBus
from hydra.core.http_client import build_scoped_client
from hydra.core.models import Target, TargetKind
from hydra.recon.api_schema import ApiEndpoint, EndpointInput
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
        ApiEndpoint("GET", "/api/users/{user_id}", (EndpointInput("user_id", "path"),)),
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
        ApiEndpoint("POST", "/api/transfer", (EndpointInput("amount", "query"),)),
        ApiEndpoint("GET", "/config.json", ()),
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


async def test_a_redirect_off_target_is_blocked_and_does_not_stop_the_run() -> None:
    hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.path == "/away":
            return httpx.Response(302, headers={"location": "http://other.example/"})
        return httpx.Response(200, text="ok")

    target = Target(kind=TargetKind.WEB, location="http://localhost")
    bus = EventBus()
    async with build_scoped_client(bus, [], httpx.MockTransport(handler)) as client:
        samples = await sample_responses(target, bus, client, [], ["/away", "/stay"])

    assert [sample.path for sample in samples] == ["/stay"]
    assert set(hosts) == {"localhost"}


async def test_a_secret_cut_by_the_length_limit_is_still_masked() -> None:
    body = " " * 270 + '{"password": "hunter2-and-much-longer-than-the-limit"}'
    async with _client(lambda _: httpx.Response(200, text=body)) as client:
        samples = await sample_responses(_TARGET, EventBus(), client, [], ["/config.json"])

    assert "hunter2" not in samples[0].snippet
