"""A reusable retry decorator for async calls to a model provider.

Both `OpenAIClient` and `AnthropicClient` need the same shape of resilience:
retry a transient failure (timeout, rate limit, flaky connection) with
backoff, and let a permanent failure (bad key, bad request) through
immediately since retrying it cannot help. Writing that loop once here, as a
decorator, keeps each provider small and means a new provider gets the same
behavior by construction instead of by copying a loop.
"""

from __future__ import annotations

from asyncio import sleep
from collections.abc import Awaitable, Callable, Coroutine
from functools import wraps
from typing import Any, ParamSpec, TypeVar

_P = ParamSpec("_P")
_T = TypeVar("_T")


def with_retry(
    *,
    max_attempts: int = 3,
    retryable_exceptions: tuple[type[Exception], ...],
    excluded_exceptions: tuple[type[Exception], ...] = (),
) -> Callable[[Callable[_P, Awaitable[_T]]], Callable[_P, Coroutine[Any, Any, _T]]]:
    """Retry an async function only when it raises a matching exception.

    `max_attempts` counts the first call. Delay before attempt N is `2**N`
    seconds (1, 2, 4, ...). `excluded_exceptions` lets a narrower, permanent
    subclass of a retryable base propagate immediately. On exhaustion the
    last exception is re-raised unchanged; the caller decides how to wrap it.
    """

    if max_attempts < 1:
        raise ValueError("max_attempts must be positive")

    def decorate(func: Callable[_P, Awaitable[_T]]) -> Callable[_P, Coroutine[Any, Any, _T]]:
        @wraps(func)
        async def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _T:
            attempt = 0
            while True:
                try:
                    return await func(*args, **kwargs)
                except excluded_exceptions:
                    raise
                except retryable_exceptions:
                    if attempt + 1 >= max_attempts:
                        raise
                await sleep(2**attempt)
                attempt += 1

        return wrapped

    return decorate
