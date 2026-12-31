"""The dashboard server.

It wires a `Dashboard` broadcaster onto the event bus, runs the pipeline as a
background task, and streams every event to connected browsers over a WebSocket.
Events are buffered and replayed to each new client, so a browser that connects
late still sees the whole run. The dashboard only listens to the bus; it never
drives the pipeline. Every run is also recorded to a file, and the same page can
show a recording again without touching any target.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from datetime import datetime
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
from hydra.dashboard.recording import EventRecorder, event_to_dict, new_recording_path
from hydra.report.coverage import RUN_END_KINDS, Coverage, CoverageTracker
from hydra.ui.terminal import TerminalView

_INDEX = Path(__file__).parent / "static" / "index.html"

# Small delay before starting the run, so a browser opened alongside the server
# connects before events begin (replay covers it either way).
_START_DELAY = 1.0

# Longest pause between two replayed events, so a slow model call is not re-lived.
_MAX_REPLAY_GAP_SECONDS = 1.0


def _coverage_event(coverage: Coverage) -> Event:
    """Wrap a run's coverage as an event the page can render."""

    return Event(
        kind="run.coverage",
        message=coverage.headline,
        data={
            "classes": [
                {"label": item.label, "status": item.status.value, "reason": item.reason}
                for item in coverage.classes
            ],
            "facts": [{"name": fact.name, "value": fact.value} for fact in coverage.facts],
        },
    )


class Dashboard:
    """Buffers run events and broadcasts them to connected WebSocket clients."""

    def __init__(self) -> None:
        self._events: list[Event] = []
        self._clients: set[WebSocket] = set()
        self._coverage = CoverageTracker()

    async def record(self, event: Event) -> None:
        """Event-bus subscriber: show the event, and the coverage once the run ends."""

        self._coverage(event)
        await self._broadcast(event)
        if event.kind in RUN_END_KINDS:
            await self._broadcast(_coverage_event(self._coverage.coverage()))

    async def _broadcast(self, event: Event) -> None:
        """Buffer an event and push it to all clients."""

        self._events.append(event)
        payload = event_to_dict(event)
        for client in set(self._clients):
            await self._safe_send(client, payload)

    async def connect(self, client: WebSocket) -> None:
        """Accept a client and replay the events seen so far."""

        await client.accept()
        self._clients.add(client)
        for event in list(self._events):
            await self._safe_send(client, event_to_dict(event))

    def disconnect(self, client: WebSocket) -> None:
        """Forget a client that has gone away."""

        self._clients.discard(client)

    async def _safe_send(self, client: WebSocket, payload: dict[str, Any]) -> None:
        """Send to one client, dropping it if the connection is broken."""

        try:
            await client.send_json(payload)
        except (WebSocketDisconnect, RuntimeError):
            self.disconnect(client)


async def _safe_run(
    orchestrator: Orchestrator, target: Target, bus: EventBus, recorder: EventRecorder
) -> None:
    """Record and run the pipeline after a short delay, reporting how it ended."""

    await asyncio.sleep(_START_DELAY)
    # Announced before recording starts, so a replay does not claim to be saved again.
    await bus.emit("run.recording", f"recording this run to {recorder.path}")
    bus.subscribe(recorder)
    try:
        await orchestrator.run(target)
    except ScopeError as error:
        await bus.emit("scope.refused", f"refused: {error}")
    except Exception as error:
        await bus.emit("run.failed", f"run stopped early: {type(error).__name__}: {error}")
        raise


async def _replay(events: list[Event], bus: EventBus) -> None:
    """Publish recorded events in order, keeping their rhythm but cutting long waits."""

    await asyncio.sleep(_START_DELAY)
    recorded_at = datetime.fromtimestamp(events[0].timestamp)
    await bus.emit("run.replay", f"REPLAY of a run recorded on {recorded_at:%Y-%m-%d %H:%M}")
    previous = events[0].timestamp
    for event in events:
        await asyncio.sleep(min(max(event.timestamp - previous, 0), _MAX_REPLAY_GAP_SECONDS))
        previous = event.timestamp
        await bus.publish(event)


def create_app(target: Target, settings: Settings) -> FastAPI:
    """Build the FastAPI app for one run against one target."""

    bus = EventBus()
    orchestrator = build_orchestrator(settings, bus)
    recorder = EventRecorder(new_recording_path(settings.report_dir))
    return _build_app(bus, _safe_run(orchestrator, target, bus, recorder))


def create_replay_app(events: list[Event]) -> FastAPI:
    """Build the FastAPI app that shows a recorded run again. No target is contacted."""

    bus = EventBus()
    return _build_app(bus, _replay(events, bus))


def _build_app(bus: EventBus, producer: Coroutine[Any, Any, None]) -> FastAPI:
    """Build the app that shows whatever `producer` publishes on the bus."""

    dashboard = Dashboard()
    bus.subscribe(dashboard.record)
    bus.subscribe(TerminalView())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(producer)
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
    """Run the dashboard server for one live run (blocking) until interrupted."""

    serve_app(create_app(target, settings), settings)


def serve_app(app: FastAPI, settings: Settings) -> None:
    """Serve a dashboard app (blocking) until interrupted."""

    uvicorn.run(
        app,
        host=settings.dashboard_host,
        port=settings.dashboard_port,
        log_level="warning",
    )
