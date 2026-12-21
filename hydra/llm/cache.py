"""An opt-in cache for LLMClient responses, keyed by the exact request.

A head's `build_prompt` output only changes when the recon it was given
changes, so running the same target twice while iterating on a head or
tuning a prompt re-asks the model for an answer it already gave. This is
never wired in by default — a head is asking a model to judge a live target,
and silently reusing a stale judgment would be the wrong default — but
`CachingLLMClient` lets a caller opt in deliberately, e.g. while developing
against the real API without re-paying for identical calls.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Any, Protocol

from hydra.llm.client import LLMClient

_Object = dict[str, Any]


class LLMCache(Protocol):
    async def get(self, key: str) -> _Object | None: ...
    async def set(self, key: str, value: _Object) -> None: ...


class InMemoryCache:
    """Isolate mutable results between callers on one event loop."""

    def __init__(self) -> None:
        self._values: dict[str, _Object] = {}
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> _Object | None:
        async with self._lock:
            return deepcopy(self._values.get(key))

    async def set(self, key: str, value: _Object) -> None:
        async with self._lock:
            self._values[key] = deepcopy(value)


class FileCache:
    """Store one JSON mapping on disk. Serializes writers within this process."""

    _writers = Lock()

    def __init__(self, path: str) -> None:
        self._path = Path(path)

    def _read(self) -> dict[str, _Object]:
        try:
            with self._path.open(encoding="utf-8") as stream:
                data = json.load(stream)
        except FileNotFoundError:
            return {}
        if not isinstance(data, dict) or not all(isinstance(v, dict) for v in data.values()):
            raise ValueError("Expected a JSON mapping of cache keys to objects")
        return data

    def _write(self, key: str, value: _Object) -> None:
        with self._writers:
            data = self._read()
            data[key] = value
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with TemporaryDirectory(dir=self._path.parent) as directory:
                temp = Path(directory) / "cache.json"
                with temp.open("w", encoding="utf-8") as stream:
                    json.dump(data, stream, allow_nan=False)
                temp.replace(self._path)

    async def get(self, key: str) -> _Object | None:
        return (await asyncio.to_thread(self._read)).get(key)

    async def set(self, key: str, value: _Object) -> None:
        await asyncio.to_thread(self._write, key, value)


class CachingLLMClient(LLMClient):
    """Wrap any LLMClient, returning a cached response instead of calling it again."""

    def __init__(self, wrapped: LLMClient, cache: LLMCache) -> None:
        self._wrapped = wrapped
        self._cache = cache

    async def complete(self, *, system: str, user: str, schema: dict[str, Any]) -> _Object:
        """Return a cached object on a hit; otherwise call through and store it."""

        key = _cache_key(system, user, schema)
        cached = await self._cache.get(key)
        if cached is not None:
            return cached
        result = await self._wrapped.complete(system=system, user=user, schema=schema)
        await self._cache.set(key, result)
        return result


def _cache_key(system: str, user: str, schema: dict[str, Any]) -> str:
    """Hash the exact request; a different schema or prompt is a different key."""

    request = json.dumps([system, user, schema], sort_keys=True, allow_nan=False)
    return hashlib.sha256(request.encode()).hexdigest()
