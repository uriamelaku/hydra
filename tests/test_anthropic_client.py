"""Tests for AnthropicClient's retry/timeout hardening.

Mirrors tests/test_openai_client.py: `_client.messages.create` is monkeypatched
to a fake, and the shared backoff sleep is patched to a no-op, so this proves
the second provider behaves identically to the first behind `LLMClient` —
exactly what golden rule #2 ("the model is swappable") claims.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from hydra.llm.anthropic_client import AnthropicClient, LLMRequestError


class _FakeTextBlock:
    def __init__(self, text: str) -> None:
        self.type = "text"
        self.text = text


class _FakeResponse:
    def __init__(self, text: str) -> None:
        self.content = [_FakeTextBlock(text)]


def _client_with_fake_create(create_mock: AsyncMock) -> AnthropicClient:
    """Build a client with api_key validation satisfied, swap in the fake call."""

    client = AnthropicClient(model="claude-test", api_key="sk-ant-fake")
    client._client.messages.create = create_mock  # type: ignore[attr-defined]
    return client


@pytest.fixture(autouse=True)
def _no_real_sleep():
    with patch("hydra.llm.retry.sleep", new=AsyncMock()):
        yield


def _schema() -> dict[str, Any]:
    return {"title": "string"}


async def test_succeeds_on_first_attempt_without_retry() -> None:
    create = AsyncMock(return_value=_FakeResponse('{"title": "ok"}'))
    client = _client_with_fake_create(create)

    result = await client.complete(system="s", user="u", schema=_schema())

    assert result == {"title": "ok"}
    assert create.call_count == 1


async def test_retries_once_on_transient_error_then_succeeds() -> None:
    from anthropic import APIConnectionError

    error = APIConnectionError(request=_fake_http_request())
    create = AsyncMock(side_effect=[error, _FakeResponse('{"title": "recovered"}')])
    client = _client_with_fake_create(create)

    result = await client.complete(system="s", user="u", schema=_schema())

    assert result == {"title": "recovered"}
    assert create.call_count == 2


async def test_raises_llm_request_error_after_exhausting_retries() -> None:
    from anthropic import APITimeoutError

    error = APITimeoutError(request=_fake_http_request())
    create = AsyncMock(side_effect=[error, error, error])
    client = _client_with_fake_create(create)

    with pytest.raises(LLMRequestError):
        await client.complete(system="s", user="u", schema=_schema())

    assert create.call_count == 3


async def test_non_transient_error_is_not_retried() -> None:
    from anthropic import AuthenticationError

    error = AuthenticationError(message="bad key", response=_fake_http_response(), body=None)
    create = AsyncMock(side_effect=error)
    client = _client_with_fake_create(create)

    with pytest.raises(type(error)):
        await client.complete(system="s", user="u", schema=_schema())

    assert create.call_count == 1


async def test_malformed_json_is_not_retried() -> None:
    create = AsyncMock(return_value=_FakeResponse("not json"))
    client = _client_with_fake_create(create)

    with pytest.raises(ValueError):
        await client.complete(system="s", user="u", schema=_schema())

    assert create.call_count == 1


def _fake_http_request() -> Any:
    import httpx

    return httpx.Request("POST", "https://api.anthropic.com")


def _fake_http_response() -> Any:
    import httpx

    return httpx.Response(status_code=401, request=_fake_http_request())
