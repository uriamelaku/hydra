"""Read a target's OpenAPI description to map its real endpoints.

Many web frameworks publish a machine-readable description of every route at a
well-known path (``/openapi.json`` for FastAPI and others). When a target
offers one, it is a far better map of the attack surface than guessing paths or
following HTML links: it lists each path, the HTTP methods it accepts, and the
parameters each one takes. Recon reads it when present and hands the heads a
precise surface to aim at, instead of proposing proofs against paths that do
not exist.

This only ever issues GET requests to fixed, well-known locations, so reading
it has no side effect on the target.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target

# Well-known locations a schema is commonly served from, tried in order.
_SCHEMA_PATHS = ("/openapi.json", "/swagger.json")

# The HTTP methods in an OpenAPI path item worth treating as real operations.
_METHODS = ("get", "post", "put", "patch", "delete")


@dataclass(frozen=True, slots=True)
class EndpointParam:
    """One parameter an endpoint accepts, and where it is carried."""

    name: str
    #: Where the parameter lives: "query", "path", "header" or "cookie".
    location: str


@dataclass(frozen=True, slots=True)
class Endpoint:
    """One operation the target exposes: a method, a path and its parameters."""

    method: str
    path: str
    params: tuple[EndpointParam, ...] = ()


async def discover_openapi(
    target: Target, bus: EventBus, client: httpx.AsyncClient
) -> list[Endpoint]:
    """Fetch and parse the target's OpenAPI schema, if it serves one.

    Returns the endpoints it describes, or an empty list when no schema is
    reachable or parseable — a target without one simply yields nothing here
    and recon falls back to crawling and common-path probing.
    """

    await bus.emit("recon.openapi.started", f"looking for an OpenAPI schema on {target.location}")

    schema = await _fetch_schema(target.location, client)
    if schema is None:
        await bus.emit("recon.openapi.absent", "no OpenAPI schema found")
        return []

    endpoints = _parse_endpoints(schema)
    for endpoint in endpoints:
        await bus.emit(
            "recon.openapi.endpoint",
            f"{endpoint.method} {endpoint.path}",
            method=endpoint.method,
            path=endpoint.path,
        )
    await bus.emit(
        "recon.openapi.done",
        f"read {len(endpoints)} endpoint(s) from the schema",
        count=len(endpoints),
    )
    return endpoints


async def _fetch_schema(base: str, client: httpx.AsyncClient) -> dict[str, Any] | None:
    """Return the first well-known schema that fetches and parses as JSON."""

    for path in _SCHEMA_PATHS:
        try:
            response = await client.get(base.rstrip("/") + path)
        except httpx.HTTPError:
            continue
        if response.status_code != httpx.codes.OK:
            continue
        try:
            parsed = response.json()
        except ValueError:
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("paths"), dict):
            return parsed
    return None


def _parse_endpoints(schema: dict[str, Any]) -> list[Endpoint]:
    """Turn a parsed OpenAPI document into a flat list of endpoints."""

    endpoints: list[Endpoint] = []
    paths = schema.get("paths", {})
    if not isinstance(paths, dict):
        return endpoints

    for path, operations in paths.items():
        if not isinstance(path, str) or not isinstance(operations, dict):
            continue
        for method, operation in operations.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    params=_parse_params(operation.get("parameters")),
                )
            )
    return endpoints


def _parse_params(raw: Any) -> tuple[EndpointParam, ...]:
    """Extract named parameters from an operation's ``parameters`` list."""

    if not isinstance(raw, list):
        return ()
    params: list[EndpointParam] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        location = item.get("in")
        params.append(EndpointParam(name=name, location=str(location) if location else "query"))
    return tuple(params)
