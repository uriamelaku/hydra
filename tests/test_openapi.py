"""Tests for OpenAPI endpoint discovery, using a mock transport (no real server)."""

from __future__ import annotations

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target, TargetKind
from hydra.recon.openapi import discover_openapi

_TARGET = Target(kind=TargetKind.WEB, location="http://test")

_SCHEMA = {
    "paths": {
        "/api/users/{user_id}": {
            "get": {"parameters": [{"name": "user_id", "in": "path"}]},
        },
        "/api/transfer": {
            "post": {"parameters": [{"name": "amount", "in": "query"}]},
        },
        "/config.json": {"get": {}},
    }
}


def _client(handler) -> httpx.AsyncClient:  # type: ignore[no-untyped-def]
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_discovers_endpoints_methods_and_params() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json=_SCHEMA)
        return httpx.Response(404)

    async with _client(handler) as client:
        endpoints = await discover_openapi(_TARGET, EventBus(), client)

    by_path = {endpoint.path: endpoint for endpoint in endpoints}
    assert set(by_path) == {"/api/users/{user_id}", "/api/transfer", "/config.json"}
    assert by_path["/api/transfer"].method == "POST"
    assert by_path["/api/users/{user_id}"].params[0].name == "user_id"
    assert by_path["/api/users/{user_id}"].params[0].location == "path"


async def test_returns_empty_when_no_schema_is_served() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    async with _client(handler) as client:
        endpoints = await discover_openapi(_TARGET, EventBus(), client)

    assert endpoints == []


async def test_ignores_a_non_json_body_at_the_schema_path() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>not a schema</html>")

    async with _client(handler) as client:
        endpoints = await discover_openapi(_TARGET, EventBus(), client)

    assert endpoints == []
