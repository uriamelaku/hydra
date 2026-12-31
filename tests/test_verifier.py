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


def _refusing_server(request: httpx.Request) -> httpx.Response:
    """A server that correctly turns away every anonymous request."""

    return httpx.Response(401, json={"message": "Unauthorized"})


async def _verify_one(handler, check: ProofCheck) -> list[Finding]:  # type: ignore[no-untyped-def]
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=True
    ) as client:
        return await Verifier(EventBus()).verify(_TARGET, [_finding(check)], client)


@pytest.mark.parametrize("title", ["Missing Authentication", "Unauthorized Access"])
async def test_401_reported_as_a_hole_is_dropped(title: str) -> None:
    """The two false positives from the real run: a refusal is not a vulnerability."""

    check = ProofCheck(method="GET", path="/workshop/api/shop/orders/1", expect_status=401)
    finding = _finding(check)
    finding.title = title
    async with _client(_refusing_server) as client:
        kept = await Verifier(EventBus()).verify(_TARGET, [finding], client)

    assert kept == []
    assert finding.verified is False


@pytest.mark.parametrize(
    "check",
    [
        ProofCheck(method="GET", path="/x", expect_status=401, expect_contains="message"),
        ProofCheck(method="GET", path="/x", expect_contains="Unauthorized"),
        ProofCheck(method="GET", path="/x", expect_contains="message"),
        ProofCheck(method="GET", path="/x", expect_header_missing="authorization"),
        ProofCheck(method="GET", path="/x", expect_status=401, expect_header_missing="x-any"),
    ],
    ids=["status-and-text", "refusal-text", "neutral-text", "auth-header", "status-and-header"],
)
async def test_refusal_is_dropped_however_the_proof_words_it(check: ProofCheck) -> None:
    assert await _verify_one(_refusing_server, check) == []


async def test_403_is_dropped() -> None:
    check = ProofCheck(method="GET", path="/admin", expect_status=403)

    assert await _verify_one(lambda request: httpx.Response(403), check) == []


async def test_refusal_text_in_a_200_page_is_dropped() -> None:
    check = ProofCheck(
        method="GET", path="/admin", expect_status=200, expect_contains="Login required"
    )

    assert await _verify_one(lambda _: httpx.Response(200, text="Login required"), check) == []


async def test_leaked_database_error_is_not_mistaken_for_a_refusal() -> None:
    leak = "Access denied for user 'root'@'localhost'"
    check = ProofCheck(method="GET", path="/search?q='", expect_contains=leak)

    assert len(await _verify_one(lambda _: httpx.Response(200, text=leak), check)) == 1


async def test_missing_hardening_header_on_a_refusal_page_is_kept() -> None:
    check = ProofCheck(method="GET", path="/", expect_header_missing="content-security-policy")

    assert len(await _verify_one(_refusing_server, check)) == 1


async def test_redirect_to_login_page_is_dropped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/admin":
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(200 if request.url.path == "/login" else 404)

    check = ProofCheck(method="GET", path="/admin", expect_status=200)

    assert await _verify_one(handler, check) == []


async def test_status_only_proof_is_dropped_when_a_made_up_path_answers_the_same() -> None:
    check = ProofCheck(method="GET", path="/admin", expect_status=200)

    assert await _verify_one(lambda _: httpx.Response(200, text="app shell"), check) == []


async def test_status_only_proof_is_kept_when_a_made_up_path_is_refused() -> None:
    control_bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/transfer":
            return httpx.Response(200)
        control_bodies.append(request.read())
        return httpx.Response(404)

    check = ProofCheck(
        method="POST", path="/api/transfer", expect_status=200, json_body={"amount": -100}
    )

    assert len(await _verify_one(handler, check)) == 1
    assert control_bodies == [b""], "the control must not carry the attack payload"
