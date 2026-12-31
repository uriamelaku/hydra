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
from hydra.recon.crawl import is_script_content_type
from hydra.recon.redact import MASKED_TOKEN, REDACTED
from hydra.recon.redact import redact as redact

# How many characters of each response body to keep. Enough to reveal the shape
# of the response and any telltale markers, without shipping whole pages.
_MAX_SNIPPET_CHARS = 300

# How many endpoints to sample at most, and how many at once. Bounds both cost
# and the load recon puts on the target.
_MAX_SAMPLES = 15
_MAX_CONCURRENT_REQUESTS = 5

# Scripts get their own slots, so a long list of endpoints cannot crowd them out.
_MAX_SCRIPT_SAMPLES = 5
_SCRIPT_SUFFIXES = (".js", ".mjs")

# A secret usually sits deep inside a script, far past the snippet limit. These
# bound the short excerpts added around the secrets that were masked there.
_MAX_EXCERPTS = 5
_EXCERPT_CHARS_BEFORE = 80
_EXCERPT_CHARS_AFTER = 20
_EXCERPT_SEPARATOR = " ... "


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

    candidates = _paths_to_sample(endpoints, paths)
    pages = [path for path in candidates if not path.endswith(_SCRIPT_SUFFIXES)]
    scripts = [path for path in candidates if path.endswith(_SCRIPT_SUFFIXES)]
    concrete = pages[:_MAX_SAMPLES] + scripts[:_MAX_SCRIPT_SAMPLES]
    limits = _limits_reached(len(pages), len(scripts))

    semaphore = asyncio.Semaphore(_MAX_CONCURRENT_REQUESTS)
    results = await asyncio.gather(
        *(_sample_one(target.location, path, client, semaphore) for path in concrete)
    )
    samples = [sample for sample in results if sample is not None]

    await bus.emit(
        "recon.sample.done",
        "; ".join([f"sampled {len(samples)} response(s)", *limits]),
        count=len(samples),
        limits=limits,
    )
    return samples


def _limits_reached(page_count: int, script_count: int) -> list[str]:
    """Describe each sampling limit that left something unread."""

    limits: list[str] = []
    if page_count > _MAX_SAMPLES:
        limits.append(f"sampled only {_MAX_SAMPLES} of {page_count} readable paths")
    if script_count > _MAX_SCRIPT_SAMPLES:
        limits.append(f"sampled only {_MAX_SCRIPT_SAMPLES} of {script_count} scripts")
    return limits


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
    # Mask first: cutting first could split a secret so its pattern no longer matches.
    masked = redact(response.text)
    return ResponseSample(
        method="GET",
        path=path,
        status=response.status_code,
        snippet=_script_snippet(masked) if _is_script(response) else masked[:_MAX_SNIPPET_CHARS],
    )


def _is_script(response: httpx.Response) -> bool:
    """True if the response is served as JavaScript."""

    return is_script_content_type(response.headers.get("content-type", ""))


def _script_snippet(masked: str) -> str:
    """Return the start of a masked script plus excerpts around its later secrets.

    Keys with a known prefix come first: they are the surest sign of a real secret.
    """

    snippet = masked[:_MAX_SNIPPET_CHARS]
    known_keys = [match.end() for match in MASKED_TOKEN.finditer(masked)]
    all_secrets = [match.end() for match in re.finditer(re.escape(REDACTED), masked)]

    excerpts: list[str] = []
    covered_ends: list[int] = []
    for end in dict.fromkeys(known_keys + all_secrets):
        if len(excerpts) == _MAX_EXCERPTS:
            break
        already_shown = any(0 <= shown - end <= _EXCERPT_CHARS_BEFORE for shown in covered_ends)
        if end <= _MAX_SNIPPET_CHARS or already_shown:
            continue
        start = max(0, end - len(REDACTED) - _EXCERPT_CHARS_BEFORE)
        excerpts.append(masked[start : end + _EXCERPT_CHARS_AFTER])
        covered_ends.append(end)
    return _EXCERPT_SEPARATOR.join([snippet, *excerpts])
