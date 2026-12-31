"""Regression tests: no request may leave the authorized scope.

Every host here is simulated by a mock transport; nothing touches the network.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from hydra.core.config import Settings
from hydra.core.events import Event, EventBus
from hydra.core.http_client import build_scoped_client
from hydra.core.models import Finding, ProofCheck, Severity, Target, TargetKind
from hydra.core.orchestrator import Orchestrator
from hydra.core.scope import ScopeError
from hydra.llm.mock_client import MockClient
from hydra.recon.surface import map_surface
from hydra.verify import Verifier

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")
_OUTSIDE_HOST = "outside.invalid"


class _FakeNetwork:
    """Answers every request and records which hosts were actually contacted."""

    def __init__(self, redirects: dict[str, str] | None = None) -> None:
        self.hosts: list[str] = []
        self._redirects = redirects or {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.hosts.append(request.url.host)
        location = self._redirects.get(request.url.path)
        if location is not None and request.url.host != _OUTSIDE_HOST:
            return httpx.Response(302, headers={"location": location})
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})


def _scoped_client(
    network: _FakeNetwork, bus: EventBus | None = None, allow_list: list[str] | None = None
) -> httpx.AsyncClient:
    return build_scoped_client(bus or EventBus(), allow_list or [], httpx.MockTransport(network))


def _finding(path: str) -> Finding:
    return Finding(
        id="auth-1",
        title="Model-supplied finding",
        severity=Severity.HIGH,
        head="auth",
        evidence="",
        proof="",
        check=ProofCheck(method="GET", path=path, expect_status=200),
    )


@pytest.mark.parametrize("path", [f"@{_OUTSIDE_HOST}/", f".{_OUTSIDE_HOST}/", ":x@outside.invalid"])
async def test_model_path_cannot_reach_another_host(path: str) -> None:
    network = _FakeNetwork()
    target = Target(kind=TargetKind.WEB, location="http://localhost")
    async with _scoped_client(network) as client:
        kept = await Verifier(EventBus()).verify(target, [_finding(path)], client)

    assert kept == []
    assert network.hosts == []


async def test_model_path_forming_an_invalid_url_is_dropped() -> None:
    network = _FakeNetwork()
    async with _scoped_client(network) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding("not-a-port")], client)

    assert kept == []
    assert network.hosts == []


@pytest.mark.parametrize("location", [f"http://{_OUTSIDE_HOST}/", f"//{_OUTSIDE_HOST}/"])
async def test_redirect_out_of_scope_is_refused_before_sending(location: str) -> None:
    network = _FakeNetwork(redirects={"/start": "/middle", "/middle": location})
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)

    async with _scoped_client(network, bus) as client:
        with pytest.raises(ScopeError):
            await client.get("http://localhost:3000/start")

    assert network.hosts == ["localhost", "localhost"]
    assert [event.kind for event in events] == ["scope.request_blocked"]
    assert events[0].data["url"] == f"http://{_OUTSIDE_HOST}/"


async def test_redirect_inside_scope_is_followed() -> None:
    network = _FakeNetwork(redirects={"/start": "http://allowed.invalid/end"})
    async with _scoped_client(network, allow_list=["http://allowed.invalid"]) as client:
        response = await client.get("http://localhost:3000/start")

    assert response.status_code == 200
    assert network.hosts == ["localhost", "allowed.invalid"]


async def test_path_that_redirects_out_of_scope_still_counts_as_existing() -> None:
    network = _FakeNetwork(redirects={"/login": f"http://{_OUTSIDE_HOST}/"})
    async with _scoped_client(network) as client:
        paths = await map_surface(_TARGET, EventBus(), client)

    assert "/login" in paths
    assert _OUTSIDE_HOST not in network.hosts


async def test_full_run_never_contacts_an_outside_host(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The whole pipeline is wired to the scoped client: recon, heads and verifier."""

    network = _FakeNetwork(redirects={"/login": f"http://{_OUTSIDE_HOST}/"})

    async def fake_send(
        transport: httpx.AsyncHTTPTransport, request: httpx.Request
    ) -> httpx.Response:
        return network(request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", fake_send)
    escaping_finding = {
        "title": "escape",
        "severity": "high",
        "evidence": "",
        "proof": "",
        "check": {"method": "GET", "path": f"@{_OUTSIDE_HOST}/", "expect_status": 200},
    }
    settings = Settings(
        llm="mock",
        model="mock",
        api_key="",
        scope_file="",
        report_file=str(tmp_path / "report.html"),
        report_dir=str(tmp_path),
        dashboard_host="",
        dashboard_port=0,
        cache_file="",
    )
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)
    # "Target:" appears in every head's prompt, so every head proposes the escape.
    llm = MockClient(scripts={"target:": {"findings": [escaping_finding]}})

    findings = await Orchestrator(settings, bus, llm, allow_list=[]).run(_TARGET)

    blocked_urls = {e.data["url"] for e in events if e.kind == "scope.request_blocked"}
    assert blocked_urls == {
        f"http://{_OUTSIDE_HOST}/",
        f"http://localhost:3000@{_OUTSIDE_HOST}/",
    }
    assert set(network.hosts) == {"localhost"}
    assert all(finding.title != "escape" for finding in findings)
