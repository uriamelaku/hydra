"""Sample a target's real responses, so the heads reason about what it returns.

Knowing an endpoint exists (from the target's API schema) is not enough: to write a
proof that reproduces, a head needs to know what the endpoint actually returns.
This module issues one safe GET per discovered endpoint and records a short,
secret-masked snippet of each response. The heads then propose proofs whose
``expect_contains`` matches text the target genuinely sends, instead of guessing.

Two safety rules hold here, matching the rest of recon:

* **No side effects.** Only GET is sampled. State-changing methods (POST, PUT,
  PATCH, DELETE) are never sent during recon, so sampling can never alter the
  target.
* **No secrets leave the machine.** Each response is run through ``redact``
  and then truncated before it is stored, so a real credential a target exposes is
  reduced to a recognizable, non-sensitive marker before any of it could reach
  a model provider.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target
from hydra.core.scope import ScopeError
from hydra.recon.api_schema import ApiEndpoint

# How many characters of each response body to keep. Enough to reveal the shape
# of the response and any telltale markers, without shipping whole pages.
_MAX_SNIPPET_CHARS = 300

# How many endpoints to sample at most, and how many at once. Bounds both cost
# and the load recon puts on the target.
_MAX_SAMPLES = 15
_MAX_CONCURRENT_REQUESTS = 5

# Secret shapes to blank out, keeping a short recognizable prefix so a head can
# still prove "a key like this is exposed" without the key itself being sent on.
_TOKEN_PREFIXES = ("sk_live_", "sk_test_", "ghp_", "AKIA", "xoxb-", "xoxp-")

# JSON-ish "secret-name": "value" pairs whose value should be blanked out.
_SECRET_VALUE = re.compile(
    r'("(?:[^"]*(?:secret|password|passwd|token|api[_-]?key|private[_-]?key)[^"]*)"\s*:\s*")'
    r'([^"]+)(")',
    re.IGNORECASE,
)

_REDACTED = "<redacted>"


@dataclass(frozen=True, slots=True)
class ResponseSample:
    """One sampled response: the concrete path requested and what came back."""

    method: str
    path: str
    status: int
    snippet: str


async def sample_responses(
    target: Target,
    bus: EventBus,
    client: httpx.AsyncClient,
    endpoints: list[ApiEndpoint],
    paths: list[str],
) -> list[ResponseSample]:
    """GET each discovered GET endpoint and path once; return masked snippets.

    Templated path segments (``/api/users/{user_id}``) are filled with a sample
    value so the request hits a real resource. Only GET is sampled; every other
    method is skipped so recon stays free of side effects.
    """

    await bus.emit("recon.sample.started", f"sampling responses from {target.location}")

    concrete = _paths_to_sample(endpoints, paths)[:_MAX_SAMPLES]
    semaphore = asyncio.Semaphore(_MAX_CONCURRENT_REQUESTS)
    results = await asyncio.gather(
        *(_sample_one(target.location, path, client, semaphore) for path in concrete)
    )
    samples = [sample for sample in results if sample is not None]

    await bus.emit(
        "recon.sample.done",
        f"sampled {len(samples)} response(s)",
        count=len(samples),
    )
    return samples


def _paths_to_sample(endpoints: list[ApiEndpoint], paths: list[str]) -> list[str]:
    """Return the concrete GET paths worth sampling, de-duplicated and in order."""

    candidates: list[str] = []
    for endpoint in endpoints:
        if endpoint.method == "GET":
            candidates.append(_fill_template(endpoint.path))
    for path in paths:
        candidates.append(_fill_template(path))
    return list(dict.fromkeys(candidates))


def _fill_template(path: str) -> str:
    """Replace ``{param}`` segments with a sample value so the path resolves."""

    return re.sub(r"\{[^}]+\}", "1", path)


async def _sample_one(
    base: str, path: str, client: httpx.AsyncClient, semaphore: asyncio.Semaphore
) -> ResponseSample | None:
    """GET one path under the concurrency limit; return a masked sample or None."""

    async with semaphore:
        try:
            response = await client.get(base.rstrip("/") + path)
        except (httpx.HTTPError, httpx.InvalidURL, ScopeError):
            return None
    return ResponseSample(
        method="GET",
        path=path,
        status=response.status_code,
        # Mask first: cutting first could split a secret so its pattern no longer matches.
        snippet=redact(response.text)[:_MAX_SNIPPET_CHARS],
    )


def redact(text: str) -> str:
    """Blank out credential-shaped substrings, keeping a recognizable marker.

    A value like ``sk_live_ABC123`` becomes ``sk_live_<redacted>`` and a
    ``"password": "hunter2"`` pair keeps its name but loses its value, so a head
    still learns a secret of that shape is present without the secret itself
    being carried any further.
    """

    masked = _SECRET_VALUE.sub(rf"\1{_REDACTED}\3", text)
    for prefix in _TOKEN_PREFIXES:
        masked = re.sub(
            re.escape(prefix) + r"[A-Za-z0-9_\-]+",
            prefix + _REDACTED,
            masked,
        )
    return masked
