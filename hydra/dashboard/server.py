"""The dashboard server.

It wires a `Dashboard` broadcaster onto the event bus, runs the pipeline as a
background task, and streams every event to connected browsers over a WebSocket.
Events are buffered and replayed to each new client, so a browser that connects
late still sees the whole run. The dashboard only listens to the bus; it never
drives the pipeline.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

from hydra.core.config import Settings
from hydra.core.events import Event, EventBus
from hydra.core.models import Target
from hydra.core.orchestrator import Orchestrator
from hydra.core.run import build_orchestrator
from hydra.core.scope import ScopeError
from hydra.ui.terminal import TerminalView

_INDEX = Path(__file__).parent / "static" / "index.html"

# Small delay before starting the run, so a browser opened alongside the server
# connects before events begin (replay covers it either way).
_START_DELAY = 1.0


def _serialize(event: Event) -> dict[str, Any]:
    """Turn an Event into a JSON-friendly dict for the browser."""

    return {
        "kind": event.kind,
        "message": event.message,
        "data": event.data,
        "timestamp": event.timestamp,
    }


class Dashboard:
    """Buffers run events and broadcasts them to connected WebSocket clients."""

    def __init__(self) -> None:
        self._events: list[Event] = []
        self._clients: set[WebSocket] = set()

    async def record(self, event: Event) -> None:
        """Event-bus subscriber: buffer the event and push it to all clients."""

        self._events.append(event)
        payload = _serialize(event)
        for client in set(self._clients):
            await self._safe_send(client, payload)

    async def connect(self, client: WebSocket) -> None:
        """Accept a client and replay the events seen so far."""

        await client.accept()
        self._clients.add(client)
        for event in list(self._events):
            await self._safe_send(client, _serialize(event))

    def disconnect(self, client: WebSocket) -> None:
        """Forget a client that has gone away."""

        self._clients.discard(client)

    async def _safe_send(self, client: WebSocket, payload: dict[str, Any]) -> None:
        """Send to one client, dropping it if the connection is broken."""

        try:
            await client.send_json(payload)
        except (WebSocketDisconnect, RuntimeError):
            self.disconnect(client)


async def _safe_run(orchestrator: Orchestrator, target: Target, bus: EventBus) -> None:
    """Run the pipeline after a short delay, reporting scope refusals as events."""

    await asyncio.sleep(_START_DELAY)
    try:
        await orchestrator.run(target)
    except ScopeError as error:
        await bus.emit("scope.refused", f"refused: {error}")


def create_app(target: Target, settings: Settings) -> FastAPI:
    """Build the FastAPI app for one run against one target."""

    bus = EventBus()
    dashboard = Dashboard()
    bus.subscribe(dashboard.record)
    bus.subscribe(TerminalView())
    orchestrator = build_orchestrator(settings, bus)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(_safe_run(orchestrator, target, bus))
        yield
        task.cancel()

    app = FastAPI(lifespan=lifespan)
    page = _INDEX.read_text(encoding="utf-8")

    @app.get("/")
    async def index() -> HTMLResponse:
        """Serve the single-page dashboard."""

        return HTMLResponse(page)

    @app.websocket("/ws")
    async def stream(websocket: WebSocket) -> None:
        """Stream run events to one browser until it disconnects."""

        await dashboard.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            dashboard.disconnect(websocket)

    return app


def serve(target: Target, settings: Settings) -> None:
    """Run the dashboard server (blocking) until interrupted."""

    app = create_app(target, settings)
    uvicorn.run(
        app,
        host=settings.dashboard_host,
        port=settings.dashboard_port,
        log_level="warning",
    )
