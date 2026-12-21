"""Crawl a web target: follow links and forms to map it beyond a fixed list.

This replaces guessing a handful of common paths with discovering what the
target actually links to. It stays same-origin, bounded in page count, and
never submits a form — it only reads what a form would send, so recon never
causes side effects on the target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Target

# How many pages to fetch at most. Keeps recon fast and bounded.
_MAX_PAGES = 25


@dataclass(frozen=True, slots=True)
class FormInfo:
    """A form the crawler found: where it submits to, and its field names."""

    action: str
    method: str
    field_names: tuple[str, ...]


@dataclass(slots=True)
class CrawlResult:
    """Everything the crawl discovered: pages, query parameters, and forms."""

    paths: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)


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
    """Breadth-first crawl of the target, same-origin, bounded in page count."""

    await bus.emit("recon.crawl.started", f"crawling {target.location}")

    origin = _origin_of(target.location)
    queue = [target.location]
    visited: set[str] = set()
    result = CrawlResult()
    query_params: set[str] = set()

    while queue and len(visited) < _MAX_PAGES:
        url = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)

        page = await _fetch_html(url, client)
        if page is None:
            continue

        path = _path_of(url)
        if path not in result.paths:
            result.paths.append(path)

        links = _PageLinks()
        links.feed(page)

        for href in links.links:
            absolute = urljoin(url, href)
            if _origin_of(absolute) != origin:
                continue
            query_params.update(_query_param_names(absolute))
            clean = absolute.split("#", 1)[0]
            if clean not in visited:
                queue.append(clean)

        for form in links.forms:
            result.forms.append(form)
            query_params.update(form.field_names)

    result.query_params = sorted(query_params)
    await bus.emit(
        "recon.crawl.done",
        f"crawled {len(result.paths)} page(s), {len(result.forms)} form(s), "
        f"{len(result.query_params)} parameter name(s)",
        paths=result.paths,
        forms=len(result.forms),
        params=result.query_params,
    )
    return result


async def _fetch_html(url: str, client: httpx.AsyncClient) -> str | None:
    """Fetch a URL and return its body if it looks like HTML, else None."""

    try:
        response = await client.get(url)
    except httpx.HTTPError:
        return None
    content_type = response.headers.get("content-type", "")
    if response.status_code != httpx.codes.OK or "html" not in content_type:
        return None
    return response.text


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
