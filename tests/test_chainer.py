"""Tests for the chainer, driven by the mock model."""

from __future__ import annotations

from hydra.chaining import Chainer
from hydra.core.events import Event, EventBus
from hydra.core.models import Finding, Severity
from hydra.llm.mock_client import MockClient


def _finding(finding_id: str, title: str) -> Finding:
    return Finding(
        id=finding_id, title=title, severity=Severity.HIGH, head="h", evidence="", proof=""
    )


async def test_builds_chain_from_known_ids() -> None:
    findings = [_finding("secrets-1", "key"), _finding("auth-1", "bac")]
    scripts = {"combine": {"chains": [{"narrative": "n", "finding_ids": ["secrets-1", "auth-1"]}]}}

    chains = await Chainer(EventBus()).chain(findings, MockClient(scripts))

    assert len(chains) == 1
    assert len(chains[0].findings) == 2


async def test_skips_when_fewer_than_two_findings() -> None:
    chains = await Chainer(EventBus()).chain([_finding("a-1", "x")], MockClient({}))
    assert chains == []


async def test_drops_chain_referencing_unknown_ids() -> None:
    findings = [_finding("a-1", "x"), _finding("b-1", "y")]
    scripts = {"combine": {"chains": [{"narrative": "n", "finding_ids": ["a-1", "missing"]}]}}

    chains = await Chainer(EventBus()).chain(findings, MockClient(scripts))

    assert chains == []


async def test_null_chains_key_does_not_crash() -> None:
    """A model answering {"chains": null} must not raise TypeError on iteration."""

    findings = [_finding("a-1", "x"), _finding("b-1", "y")]
    scripts = {"combine": {"chains": None}}
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)

    chains = await Chainer(bus).chain(findings, MockClient(scripts))

    assert chains == []
    # The schema validator should surface this, not just the defensive coercion.
    warnings = [event for event in events if event.kind == "chain.schema_warning"]
    assert len(warnings) == 1
    assert "chains" in warnings[0].data["errors"][0]
