"""Tests for the verifier, using a mock HTTP transport (no real server)."""

from __future__ import annotations

import httpx
import pytest

from hydra.core.events import EventBus
from hydra.core.models import FileCheck, Finding, ProofCheck, Severity, Target, TargetKind
from hydra.verify import Verifier

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


def _finding(check: ProofCheck | FileCheck | None) -> Finding:
    return Finding(
        id="auth-1",
        title="Broken access control",
        severity=Severity.HIGH,
        head="auth",
        evidence="",
        proof="",
        check=check,
    )


def _client(handler) -> httpx.AsyncClient:  # type: ignore[no-untyped-def]
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_finding_is_kept_when_check_reproduces() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="user2@demo")

    check = ProofCheck(
        method="GET", path="/api/users/2", expect_status=200, expect_contains="user2@demo"
    )
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert len(kept) == 1
    assert kept[0].verified is True


async def test_finding_is_dropped_when_check_fails() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    check = ProofCheck(method="GET", path="/api/users/2", expect_status=200)
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert kept == []


async def test_check_sends_headers_and_json_body() -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth_header"] = request.headers.get("authorization")
        seen["body"] = request.read()
        return httpx.Response(200, text="updated")

    check = ProofCheck(
        method="POST",
        path="/api/account/email",
        expect_status=200,
        expect_contains="updated",
        headers={"Authorization": "Bearer test-token"},
        json_body={"email": "new@example.com"},
    )
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert len(kept) == 1
    assert seen["auth_header"] == "Bearer test-token"
    assert b"new@example.com" in seen["body"]  # type: ignore[operator]


async def test_finding_without_check_is_dropped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="anything")

    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(None)], client)

    assert kept == []


@pytest.mark.parametrize(
    "check",
    [
        ProofCheck(method="GET", path="/"),
        ProofCheck(method="GET", path="/", expect_contains=""),
        ProofCheck(method="GET", path="/", expect_contains="  \n"),
        ProofCheck(method="GET", path="/", expect_header_missing=""),
    ],
    ids=["no-expectation", "empty-text", "blank-text", "empty-header"],
)
async def test_check_without_expected_result_is_dropped(check: ProofCheck) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="any page  \n")

    finding = _finding(check)
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [finding], client)

    assert kept == []
    assert finding.verified is False


async def test_check_with_only_expected_text_is_kept() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="SECRET_KEY=abc")

    check = ProofCheck(method="GET", path="/config.json", expect_contains="SECRET_KEY")
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert len(kept) == 1


async def test_file_check_is_kept_when_pattern_still_present(tmp_path) -> None:
    secret_file = tmp_path / "settings.py"
    secret_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    check = FileCheck(file_path=str(secret_file), pattern=r"AKIA[0-9A-Z]{16}")

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("FileCheck must not make an HTTP request")

    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert len(kept) == 1
    assert kept[0].verified is True


async def test_file_check_is_dropped_when_secret_was_removed(tmp_path) -> None:
    secret_file = tmp_path / "settings.py"
    secret_file.write_text("API_KEY = None\n")
    check = FileCheck(file_path=str(secret_file), pattern=r"AKIA[0-9A-Z]{16}")

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("FileCheck must not make an HTTP request")

    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert kept == []


async def test_expect_header_missing_is_kept_when_still_absent() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="")

    check = ProofCheck(method="GET", path="/", expect_header_missing="content-security-policy")
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert len(kept) == 1


async def test_expect_header_missing_is_dropped_when_header_was_added() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text="", headers={"Content-Security-Policy": "default-src 'self'"}
        )

    check = ProofCheck(method="GET", path="/", expect_header_missing="content-security-policy")
    async with _client(handler) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)

    assert kept == []
