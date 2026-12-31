"""The scoped HTTP client — the only client allowed to talk to a target.

Checking the starting address is not enough: a model-supplied path or a redirect
can lead to another host. This client re-checks every request, including each
redirect hop, against the scope gate before anything is sent.
"""

from __future__ import annotations

import httpx

from hydra.core.config import REQUEST_TIMEOUT_SECONDS
from hydra.core.events import EventBus
from hydra.core.scope import ScopeError, check_url


def build_scoped_client(
    bus: EventBus,
    allow_list: list[str],
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Return a client that raises ScopeError instead of sending out-of-scope requests.

    `transport` exists so tests can observe what would reach the network.
    """

    async def refuse_out_of_scope(request: httpx.Request) -> None:
        """Check the final URL. httpx calls this before every hop, redirects included."""

        try:
            check_url(str(request.url), allow_list)
        except ScopeError:
            await bus.emit(
                "scope.request_blocked",
                f"blocked {request.method} request to out-of-scope host '{request.url.host}'",
                method=request.method,
                url=str(request.url),
            )
            raise

    return httpx.AsyncClient(
        timeout=REQUEST_TIMEOUT_SECONDS,
        follow_redirects=True,
        event_hooks={"request": [refuse_out_of_scope]},
        transport=transport,
    )
