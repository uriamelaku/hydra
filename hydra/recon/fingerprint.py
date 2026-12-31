"""Fingerprint a web target: detect server and technology hints.

This is the first half of recon. It makes one request to the target's base URL
and reads what the response reveals, so the orchestrator can decide which heads
are worth waking. It never fails the run: an unreachable target yields an empty
fingerprint and an event saying so.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target
from hydra.core.scope import ScopeError


@dataclass(slots=True)
class Fingerprint:
    """What a single look at the target revealed."""

    reachable: bool
    status: int | None = None
    server: str | None = None
    powered_by: str | None = None
    #: Every response header, lowercase keys. httpx.Headers is itself
    #: case-insensitive, but a plain dict isn't, so lowercasing here means
    #: any later lookup (e.g. security_headers) never has to think about it.
    headers: dict[str, str] = field(default_factory=dict)


async def fingerprint(target: Target, bus: EventBus, client: httpx.AsyncClient) -> Fingerprint:
    """Make one request to the target and summarize what it exposes."""

    await bus.emit("recon.fingerprint.started", f"fingerprinting {target.location}")
    try:
        response = await client.get(target.location)
    except (httpx.HTTPError, ScopeError) as error:
        await bus.emit(
            "recon.fingerprint.unreachable",
            f"target unreachable: {error}",
            location=target.location,
        )
        return Fingerprint(reachable=False)

    result = Fingerprint(
        reachable=True,
        status=response.status_code,
        server=response.headers.get("server"),
        powered_by=response.headers.get("x-powered-by"),
        headers={key.lower(): value for key, value in response.headers.items()},
    )
    await bus.emit(
        "recon.fingerprint.done",
        f"reachable, status {result.status}, server {result.server or 'unknown'}",
        status=result.status,
        server=result.server,
        powered_by=result.powered_by,
    )
    return result
