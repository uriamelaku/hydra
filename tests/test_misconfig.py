"""Tests for the deterministic misconfig head (mock HTTP transport, no network)."""

from __future__ import annotations

import httpx

from hydra.attackers.misconfig import MisconfigAttacker
from hydra.core.events import EventBus
from hydra.core.http_client import build_scoped_client
from hydra.core.models import ProofCheck, Severity, Target, TargetKind
from hydra.llm.mock_client import MockClient
from hydra.recon.fingerprint import Fingerprint
from hydra.recon.result import ReconResult

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")
_OUTSIDE_TARGET = Target(kind=TargetKind.WEB, location="http://outside.invalid")


def _recon() -> ReconResult:
    return ReconResult(fingerprint=Fingerprint(reachable=True, status=200))


async def _run(handler, target: Target = _TARGET) -> list:  # type: ignore[no-untyped-def]
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await MisconfigAttacker().run(target, _recon(), EventBus(), MockClient({}), client)


def test_applies_only_when_target_reachable() -> None:
    assert MisconfigAttacker().applies_to(_recon()) is True
    assert (
        MisconfigAttacker().applies_to(ReconResult(fingerprint=Fingerprint(reachable=False)))
        is False
    )


async def test_flags_a_planted_exposed_git_config() -> None:
    """One planted hole it must find: a served /.git/config."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.git/config":
            return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0\n")
        return httpx.Response(404, text="not found")

    findings = await _run(handler)

    git = [f for f in findings if f.id == "misconfig-.git-config"]
    assert len(git) == 1
    assert git[0].severity == Severity.HIGH
    assert git[0].head == "misconfig"
    check = git[0].check
    assert isinstance(check, ProofCheck)
    assert (check.method, check.path, check.expect_status) == ("GET", "/.git/config", 200)
    assert check.expect_contains == "[core]"


async def test_flags_directory_listing_and_trace() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "TRACE":
            return httpx.Response(200, text="TRACE / HTTP/1.1")
        if request.url.path == "/uploads/":
            return httpx.Response(200, text="<title>Index of /uploads</title>")
        return httpx.Response(404, text="not found")

    findings = await _run(handler)
    ids = {f.id for f in findings}

    assert "misconfig-uploads" in ids
    assert "misconfig-http-trace" in ids
    trace = next(f for f in findings if f.id == "misconfig-http-trace")
    assert isinstance(trace.check, ProofCheck)
    assert trace.check.method == "TRACE"


async def test_leaves_a_clean_target_alone() -> None:
    """One clean target it must not flag: nothing sensitive, TRACE refused."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "TRACE":
            return httpx.Response(405, text="method not allowed")
        if request.url.path == "/":
            return httpx.Response(200, text="<html>home</html>")
        return httpx.Response(404, text="not found")

    assert await _run(handler) == []


async def test_always_200_site_is_not_flagged() -> None:
    """A site that answers 200 to everything, including the control, is left alone.

    The control response carries the same body as the probed paths, so no marker
    can distinguish a real resource and nothing is reported.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "TRACE":
            return httpx.Response(405)
        return httpx.Response(200, text="<html>same page for every path</html>")

    assert await _run(handler) == []


async def test_marker_present_on_control_is_discarded() -> None:
    """Even a real-looking marker is ignored when the nonexistent control also has it."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "TRACE":
            return httpx.Response(405)
        # Every path, control included, returns the git marker: it discriminates nothing.
        return httpx.Response(200, text="[core]")

    findings = await _run(handler)
    assert all(f.id != "misconfig-.git-config" for f in findings)


async def test_refuses_an_unapproved_host() -> None:
    """Every probe goes through the scope gate: an out-of-scope target is never contacted."""

    contacted: list[str] = []

    def network(request: httpx.Request) -> httpx.Response:
        contacted.append(request.url.host)
        return httpx.Response(200, text="[core]")

    client = build_scoped_client(EventBus(), [], httpx.MockTransport(network))
    async with client:
        findings = await MisconfigAttacker().run(
            _OUTSIDE_TARGET, _recon(), EventBus(), MockClient({}), client
        )

    assert findings == []
    assert contacted == []
