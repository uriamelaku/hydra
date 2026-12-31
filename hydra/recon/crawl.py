"""Crawl a web target: follow links and forms to map it beyond a fixed list.

This replaces guessing a handful of common paths with discovering what the
target actually links to. It stays same-origin, bounded in page count, and
never submits a form — it only reads what a form would send, so recon never
causes side effects on the target.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target
from hydra.core.scope import ScopeError

# How many pages to fetch at most. Keeps recon fast and bounded.
_MAX_PAGES = 25

# How many pages to fetch at once. Bounds concurrency so a page with many
# links can't open an unbounded number of connections to the target.
_MAX_CONCURRENT_REQUESTS = 5

# How servers label JavaScript, e.g. text/javascript or application/x-javascript.
_SCRIPT_CONTENT_TYPES = ("javascript", "ecmascript")


@dataclass(frozen=True, slots=True)
class FormInfo:
    """A form the crawler found: where it submits to, and its field names."""

    action: str
    method: str
    field_names: tuple[str, ...]


@dataclass(slots=True)
class CrawlResult:
    """Everything the crawl discovered: pages, scripts, query parameters, and forms.

    `paths` holds both pages and scripts, because everything in it is read again
    when responses are sampled. `scripts` names the ones that are JavaScript.
    """

    paths: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _FetchedPage:
    """One readable response: its text, and whether that text is JavaScript."""

    text: str
    is_script: bool


class _PageLinks(HTMLParser):
    """Extracts link targets and form fields from one HTML page."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[FormInfo] = []
        self._current_form_action: str | None = None
        self._current_form_method = "GET"
        self._current_form_fields: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag in ("a", "link") and attr_map.get("href"):
            self.links.append(attr_map["href"] or "")
        elif tag == "script" and attr_map.get("src"):
            self.links.append(attr_map["src"] or "")
        elif tag == "form":
            self._current_form_action = attr_map.get("action") or ""
            self._current_form_method = (attr_map.get("method") or "GET").upper()
            self._current_form_fields = []
        elif tag in ("input", "select", "textarea") and self._current_form_action is not None:
            name = attr_map.get("name")
            if name:
                self._current_form_fields.append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form_action is not None:
            self.forms.append(
                FormInfo(
                    action=self._current_form_action,
                    method=self._current_form_method,
                    field_names=tuple(self._current_form_fields),
                )
            )
            self._current_form_action = None


async def crawl(target: Target, bus: EventBus, client: httpx.AsyncClient) -> CrawlResult:
    """Breadth-first crawl of the target, same-origin, bounded in page count.

    Fetches each BFS level's pages concurrently (bounded by a semaphore)
    rather than one at a time, so a target with many pages crawls in a few
    round trips instead of one request per page.
    """

    await bus.emit("recon.crawl.started", f"crawling {target.location}")

    origin = _origin_of(target.location)
    frontier = [target.location]
    visited: set[str] = set()
    discovered = {target.location}
    result = CrawlResult()
    query_params: set[str] = set()
    semaphore = asyncio.Semaphore(_MAX_CONCURRENT_REQUESTS)

    while frontier and len(visited) < _MAX_PAGES:
        budget = _MAX_PAGES - len(visited)
        batch = [url for url in dict.fromkeys(frontier) if url not in visited][:budget]
        if not batch:
            break
        visited.update(batch)

        pages = await asyncio.gather(
            *(_fetch_page_limited(url, client, semaphore) for url in batch)
        )

        next_frontier: list[str] = []
        for url, page in zip(batch, pages, strict=True):
            if page is None:
                continue

            path = _path_of(url)
            if path not in result.paths:
                result.paths.append(path)
            if page.is_script:
                if path not in result.scripts:
                    result.scripts.append(path)
                continue

            links = _PageLinks()
            links.feed(page.text)

            for href in links.links:
                absolute = urljoin(url, href)
                if _origin_of(absolute) != origin:
                    continue
                query_params.update(_query_param_names(absolute))
                clean = absolute.split("#", 1)[0]
                discovered.add(clean)
                if clean not in visited:
                    next_frontier.append(clean)

            for form in links.forms:
                if _origin_of(urljoin(url, form.action)) != origin:
                    continue
                result.forms.append(form)
                query_params.update(form.field_names)

        frontier = next_frontier

    result.query_params = sorted(query_params)
    limits = _limits_reached(unread_count=len(discovered - visited))
    page_count = len(result.paths) - len(result.scripts)
    summary = (
        f"crawled {page_count} page(s), {len(result.scripts)} script(s), "
        f"{len(result.forms)} form(s), {len(result.query_params)} parameter name(s)"
    )
    await bus.emit(
        "recon.crawl.done",
        "; ".join([summary, *limits]),
        paths=result.paths,
        scripts=result.scripts,
        forms=len(result.forms),
        params=result.query_params,
        limits=limits,
    )
    return result


def _limits_reached(unread_count: int) -> list[str]:
    """Describe the page limit if it left discovered links unread."""

    if unread_count == 0:
        return []
    return [f"stopped at the {_MAX_PAGES}-page limit with {unread_count} link(s) unread"]


async def _fetch_page_limited(
    url: str, client: httpx.AsyncClient, semaphore: asyncio.Semaphore
) -> _FetchedPage | None:
    """Fetch a URL under the concurrency limit; return it if it's HTML or JavaScript."""

    async with semaphore:
        try:
            response = await client.get(url)
        except (httpx.HTTPError, ScopeError):
            return None
    content_type = response.headers.get("content-type", "")
    is_script = is_script_content_type(content_type)
    if response.status_code != httpx.codes.OK or not (is_script or "html" in content_type):
        return None
    return _FetchedPage(text=response.text, is_script=is_script)


def is_script_content_type(content_type: str) -> bool:
    """True if a content-type header names JavaScript."""

    return any(name in content_type.lower() for name in _SCRIPT_CONTENT_TYPES)


def _origin_of(url: str) -> tuple[str, str]:
    """Return (scheme, host) so same-origin checks ignore path and query."""

    parsed = urlparse(url)
    return (parsed.scheme, parsed.netloc)


def _path_of(url: str) -> str:
    """Return the path component of a URL, defaulting to '/'."""

    return urlparse(url).path or "/"


def _query_param_names(url: str) -> set[str]:
    """Return the names of query parameters present in a URL."""

    query = urlparse(url).query
    names = set()
    for pair in query.split("&"):
        if "=" in pair:
            names.add(pair.split("=", 1)[0])
        elif pair:
            names.add(pair)
    return names
