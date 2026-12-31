"""Tests for the shared hydra.llm.retry.with_retry decorator."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from hydra.llm.retry import with_retry


class _Transient(Exception):
    pass


class _Permanent(_Transient):
    pass


@pytest.fixture(autouse=True)
def _no_real_sleep():
    with patch("hydra.llm.retry.sleep", new=AsyncMock()):
        yield


async def test_succeeds_without_retry_when_no_error() -> None:
    calls = AsyncMock(return_value="ok")

    @with_retry(retryable_exceptions=(_Transient,))
    async def call() -> str:
        return await calls()

    assert await call() == "ok"
    assert calls.call_count == 1


async def test_retries_transient_error_then_succeeds() -> None:
    calls = AsyncMock(side_effect=[_Transient("flaky"), "recovered"])

    @with_retry(max_attempts=3, retryable_exceptions=(_Transient,))
    async def call() -> str:
        return await calls()

    assert await call() == "recovered"
    assert calls.call_count == 2


async def test_raises_after_exhausting_attempts() -> None:
    calls = AsyncMock(side_effect=_Transient("always flaky"))

    @with_retry(max_attempts=3, retryable_exceptions=(_Transient,))
    async def call() -> str:
        return await calls()

    with pytest.raises(_Transient):
        await call()
    assert calls.call_count == 3


async def test_excluded_subclass_is_not_retried() -> None:
    calls = AsyncMock(side_effect=_Permanent("bad request"))

    @with_retry(
        max_attempts=3,
        retryable_exceptions=(_Transient,),
        excluded_exceptions=(_Permanent,),
    )
    async def call() -> str:
        return await calls()

    with pytest.raises(_Permanent):
        await call()
    assert calls.call_count == 1


def test_rejects_non_positive_max_attempts() -> None:
    with pytest.raises(ValueError):
        with_retry(max_attempts=0, retryable_exceptions=(_Transient,))
