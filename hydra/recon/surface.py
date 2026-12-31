"""Map a web target's attack surface: which common paths respond.

This is the second half of recon. For the skeleton it probes a small set of
common paths and records which ones exist, giving the heads a starting map.
It will grow (crawling, parameter discovery) without changing its interface.
"""

from __future__ import annotations

import asyncio

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target
from hydra.core.scope import ScopeError

# Common paths worth checking on almost any web target.
_COMMON_PATHS = ("/", "/robots.txt", "/api", "/login", "/admin")


async def map_surface(target: Target, bus: EventBus, client: httpx.AsyncClient) -> list[str]:
    """Probe common paths concurrently and return the ones that responded."""

    await bus.emit("recon.surface.started", f"mapping surface of {target.location}")

    exists = await asyncio.gather(
        *(_path_exists(target.location, path, client) for path in _COMMON_PATHS)
    )
    found = [path for path, responded in zip(_COMMON_PATHS, exists, strict=True) if responded]
    for path in found:
        await bus.emit("recon.surface.path", f"found {path}", path=path)

    await bus.emit(
        "recon.surface.done",
        f"mapped {len(found)} path(s)",
        paths=found,
    )
    return found


async def _path_exists(base: str, path: str, client: httpx.AsyncClient) -> bool:
    """True if the path responds with anything other than 404 or an error."""

    url = base.rstrip("/") + path
    try:
        response = await client.get(url)
    except httpx.HTTPError:
        return False
    except ScopeError:
        # The path did respond: it redirected out of scope, and that hop was refused.
        return True
    return response.status_code != httpx.codes.NOT_FOUND
