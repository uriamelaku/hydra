"""Read the target's own API description to learn its endpoints and inputs.

An API-only target has no HTML links to crawl, but many frameworks publish an
OpenAPI (or Swagger) document listing every route and what each one accepts.
This module reads that document. It never calls the endpoints it learns about,
so a documented state-changing route is recorded without being triggered.

The document is written by the target, so nothing in it is trusted: malformed
parts are skipped, and routes served from another origin are never reported.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target

# Where common frameworks publish their API description by default.
_SCHEMA_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/swagger/v1/swagger.json",
)

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

# Bounds on what one document may add to the prompts built from recon.
_MAX_ENDPOINTS = 200
_MAX_TOKEN_LENGTH = 200


@dataclass(frozen=True, slots=True)
class EndpointInput:
    """One named value an endpoint accepts, and where the request carries it."""

    name: str
    location: str


@dataclass(frozen=True, slots=True)
class ApiEndpoint:
    """One documented route. Its path may be a template, like /items/{id}."""

    method: str
    path: str
    inputs: tuple[EndpointInput, ...] = ()


async def discover_endpoints(
    target: Target, bus: EventBus, client: httpx.AsyncClient
) -> list[ApiEndpoint]:
    """Return the endpoints documented by the target's API description, if any."""

    await bus.emit("recon.api_schema.started", f"looking for an API schema on {target.location}")

    urls = [target.location.rstrip("/") + path for path in _SCHEMA_PATHS]
    documents = await asyncio.gather(*(_fetch_schema(url, client) for url in urls))
    for url, document in zip(urls, documents, strict=True):
        if document is None:
            continue
        documented = _all_endpoints(document, url)
        endpoints = documented[:_MAX_ENDPOINTS]
        limits = _limits_reached(len(documented))
        summary = f"{url} documents {len(documented)} endpoint(s) on this target"
        await bus.emit(
            "recon.api_schema.done",
            "; ".join([summary, *limits]),
            endpoints=[f"{endpoint.method} {endpoint.path}" for endpoint in endpoints],
            limits=limits,
        )
        return endpoints

    await bus.emit("recon.api_schema.done", "no API schema found", endpoints=[], limits=[])
    return []


def parse_endpoints(document: dict[str, Any], document_url: str) -> list[ApiEndpoint]:
    """Extract the same-origin endpoints of a document, up to the endpoint limit."""

    return _all_endpoints(document, document_url)[:_MAX_ENDPOINTS]


def _limits_reached(documented_count: int) -> list[str]:
    """Describe the endpoint limit if the document lists more than we keep."""

    if documented_count <= _MAX_ENDPOINTS:
        return []
    return [f"kept only {_MAX_ENDPOINTS} of {documented_count} documented endpoints"]


def _all_endpoints(document: dict[str, Any], document_url: str) -> list[ApiEndpoint]:
    """Extract every same-origin endpoint from an OpenAPI 3 or Swagger 2 document."""

    endpoints: list[ApiEndpoint] = []
    for path, raw_path_item in _as_dict(document.get("paths")).items():
        path_item = _as_dict(raw_path_item)
        for method in _HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            prefix = _same_origin_prefix(document, path_item, operation, document_url)
            if prefix is None or not path.startswith("/") or not _is_plain_token(prefix + path):
                continue
            inputs = tuple(dict.fromkeys(_inputs_of(document, path_item, operation)))
            endpoints.append(ApiEndpoint(method.upper(), prefix + path, inputs))
    return endpoints


async def _fetch_schema(url: str, client: httpx.AsyncClient) -> dict[str, Any] | None:
    """Fetch one candidate URL; return its content if it is an API description.

    Redirects are not followed, so the target cannot send this request elsewhere.
    """

    try:
        response = await client.get(url, follow_redirects=False)
    except httpx.HTTPError:
        return None
    if response.status_code != httpx.codes.OK:
        return None
    try:
        document = response.json()
    except (ValueError, RecursionError):
        return None
    is_schema = isinstance(document, dict) and ("openapi" in document or "swagger" in document)
    return document if is_schema else None


def _same_origin_prefix(
    document: dict[str, Any],
    path_item: dict[str, Any],
    operation: dict[str, Any],
    document_url: str,
) -> str | None:
    """Return the path prefix of the first same-origin server, or None if all are elsewhere."""

    for server_url in _server_urls(document, path_item, operation):
        try:
            server = urlparse(urljoin(document_url, server_url))
        except ValueError:
            continue
        origin = urlparse(document_url)
        if (server.scheme, server.netloc) == (origin.scheme, origin.netloc):
            return server.path.rstrip("/")
    return None


def _server_urls(
    document: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]
) -> list[str]:
    """Return the base URLs an operation is served from, most specific level first."""

    if "swagger" in document:
        host = document.get("host")
        base_path = str(document.get("basePath") or "/")
        return [f"//{host}{base_path}" if host else base_path]

    for level in (operation, path_item, document):
        servers = _as_list(level.get("servers"))
        if servers:
            return [str(_as_dict(server).get("url", "/")) for server in servers]
    return ["/"]


def _inputs_of(
    document: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]
) -> Iterator[EndpointInput]:
    """Yield every named input of an operation: parameters first, then body fields."""

    declared = _as_list(path_item.get("parameters")) + _as_list(operation.get("parameters"))
    for raw_parameter in declared:
        parameter = _resolve(document, raw_parameter)
        location = parameter.get("in")
        if location == "body":  # Swagger 2 declares the request body as a parameter.
            yield from _body_fields(document, parameter.get("schema"))
        elif _is_plain_token(parameter.get("name")) and _is_plain_token(location):
            yield EndpointInput(str(parameter["name"]), str(location))

    body = _resolve(document, operation.get("requestBody"))
    for media_type in _as_dict(body.get("content")).values():
        yield from _body_fields(document, _as_dict(media_type).get("schema"))


def _body_fields(document: dict[str, Any], schema: Any) -> Iterator[EndpointInput]:
    """Yield the top-level field names of a request body schema."""

    for name in _as_dict(_resolve(document, schema).get("properties")):
        if _is_plain_token(name):
            yield EndpointInput(name, "body")


def _resolve(document: dict[str, Any], node: Any) -> dict[str, Any]:
    """Follow one reference inside the document. External references are never fetched."""

    reference = _as_dict(node).get("$ref")
    if not isinstance(reference, str):
        return _as_dict(node)
    if not reference.startswith("#/"):
        return {}
    resolved: Any = document
    for key in reference.removeprefix("#/").split("/"):
        resolved = _as_dict(resolved).get(key.replace("~1", "/").replace("~0", "~"))
    return _as_dict(resolved)


def _is_plain_token(value: Any) -> bool:
    """True for a short string without spaces or control characters.

    These strings end up in model prompts, so free text posing as a name is refused.
    """

    return (
        isinstance(value, str)
        and 0 < len(value) <= _MAX_TOKEN_LENGTH
        and value.isprintable()
        and " " not in value
    )


def _as_dict(value: Any) -> dict[str, Any]:
    """Return the value if it is a dict, otherwise an empty one."""

    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    """Return the value if it is a list, otherwise an empty one."""

    return value if isinstance(value, list) else []
