"""Tests for hydra.llm.cache."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hydra.llm.cache import CachingLLMClient, FileCache, InMemoryCache
from hydra.llm.client import LLMClient


class _CountingClient(LLMClient):
    """Returns a fixed response but counts how many times it was actually called."""

    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response
        self.calls = 0

    async def complete(self, *, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return self._response


async def test_in_memory_cache_round_trips() -> None:
    cache = InMemoryCache()
    assert await cache.get("k") is None

    await cache.set("k", {"a": 1})
    assert await cache.get("k") == {"a": 1}


async def test_file_cache_round_trips(tmp_path: Path) -> None:
    cache = FileCache(str(tmp_path / "cache.json"))
    assert await cache.get("k") is None

    await cache.set("k", {"a": 1})
    assert await cache.get("k") == {"a": 1}

    # A fresh instance reading the same file sees the same value.
    other = FileCache(str(tmp_path / "cache.json"))
    assert await other.get("k") == {"a": 1}


async def test_caching_client_calls_wrapped_once_per_distinct_request() -> None:
    inner = _CountingClient({"findings": []})
    client = CachingLLMClient(inner, InMemoryCache())

    first = await client.complete(system="s", user="u", schema={"type": "object"})
    second = await client.complete(system="s", user="u", schema={"type": "object"})

    assert first == second == {"findings": []}
    assert inner.calls == 1


async def test_caching_client_treats_a_different_request_as_a_miss() -> None:
    inner = _CountingClient({"findings": []})
    client = CachingLLMClient(inner, InMemoryCache())

    await client.complete(system="s", user="u1", schema={"type": "object"})
    await client.complete(system="s", user="u2", schema={"type": "object"})

    assert inner.calls == 2
