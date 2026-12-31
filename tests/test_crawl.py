"""Tests for the crawler: link following, same-origin limits, form extraction."""

from __future__ import annotations

import httpx

from hydra.core.events import Event, EventBus
from hydra.core.models import Target, TargetKind
from hydra.recon.crawl import crawl

_TARGET = Target(kind=TargetKind.WEB, location="http://test/")

_PAGES = {
    "/": """
        <html><body>
            <a href="/about">About</a>
            <a href="/search?q=hello&sort=asc">Search</a>
            <a href="http://other.example/evil">Off-site</a>
            <form action="/login" method="post">
                <input name="username">
                <input name="password">
            </form>
        </body></html>
    """,
    "/about": "<html><body>No links here.</body></html>",
    "/search": "<html><body>Results.</body></html>",
}


def _handler(request: httpx.Request) -> httpx.Response:
    body = _PAGES.get(request.url.path)
    if body is None:
        return httpx.Response(404)
    return httpx.Response(200, text=body, headers={"content-type": "text/html"})


async def test_crawl_follows_same_origin_links_only() -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        result = await crawl(_TARGET, EventBus(), client)

    assert "/" in result.paths
    assert "/about" in result.paths
    assert "/search" in result.paths
    assert not any("other.example" in path for path in result.paths)


async def test_crawl_discovers_query_params_from_links() -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        result = await crawl(_TARGET, EventBus(), client)

    assert "q" in result.query_params
    assert "sort" in result.query_params


async def test_crawl_discovers_form_fields() -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        result = await crawl(_TARGET, EventBus(), client)

    assert len(result.forms) == 1
    form = result.forms[0]
    assert form.action == "/login"
    assert form.method == "POST"
    assert set(form.field_names) == {"username", "password"}
    assert "username" in result.query_params


async def test_crawl_ignores_forms_that_submit_off_site() -> None:
    page = '<form action="http://other.example/collect"><input name="card"></form>'
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, text=page, headers={"content-type": "text/html"})
    )
    async with httpx.AsyncClient(transport=transport) as client:
        result = await crawl(_TARGET, EventBus(), client)

    assert result.forms == []
    assert result.query_params == []


async def test_crawl_keeps_served_scripts() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app.js":
            script = "const link = '<a href=\"/not-a-link\">';"
            return httpx.Response(200, text=script, headers={"content-type": "text/javascript"})
        page = '<script src="/app.js?v=3"></script>'
        return httpx.Response(200, text=page, headers={"content-type": "text/html"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await crawl(_TARGET, EventBus(), client)

    assert result.scripts == ["/app.js"]
    assert result.paths == ["/", "/app.js"]


async def test_crawl_reports_the_page_limit_only_when_links_were_left_unread() -> None:
    async def limits_for(link_count: int) -> list[str]:
        page = "".join(f'<a href="/page{number}">x</a>' for number in range(link_count))
        transport = httpx.MockTransport(
            lambda _: httpx.Response(200, text=page, headers={"content-type": "text/html"})
        )
        events: list[Event] = []
        bus = EventBus()
        bus.subscribe(events.append)
        async with httpx.AsyncClient(transport=transport) as client:
            await crawl(_TARGET, bus, client)
        return events[-1].data["limits"]

    assert await limits_for(24) == []
    assert await limits_for(30) == ["stopped at the 25-page limit with 6 link(s) unread"]
