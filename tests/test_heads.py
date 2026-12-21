"""Tests for every attack head, driven by the mock model (no network, no API)."""

from __future__ import annotations

import httpx
import pytest

from hydra.attackers import default_heads
from hydra.attackers.base import Attacker, LLMAttacker
from hydra.core.events import Event, EventBus
from hydra.core.models import Target, TargetKind
from hydra.llm.mock_client import MockClient
from hydra.llm.mock_scripts import DEMO_SCRIPTS
from hydra.recon.fingerprint import Fingerprint
from hydra.recon.result import ReconResult

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


def _recon(reachable: bool) -> ReconResult:
    return ReconResult(fingerprint=Fingerprint(reachable=reachable), paths=["/"])


@pytest.mark.parametrize("head", default_heads(), ids=lambda head: head.name)
async def test_head_applies_only_when_reachable(head: Attacker) -> None:
    assert head.applies_to(_recon(reachable=True))
    assert not head.applies_to(_recon(reachable=False))


@pytest.mark.parametrize(
    "head",
    [head for head in default_heads() if isinstance(head, LLMAttacker)],
    ids=lambda head: head.name,
)
async def test_head_produces_a_structured_finding(head: Attacker) -> None:
    """Deterministic heads (e.g. security_headers) have their own dedicated tests —
    this one is specifically about the model-driven path through MockClient."""

    llm = MockClient(scripts=DEMO_SCRIPTS)
    async with httpx.AsyncClient() as client:
        findings = await head.run(_TARGET, _recon(reachable=True), EventBus(), llm, client)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.head == head.name
    assert finding.check is not None
    assert finding.verified is False


class _NullFindingsHead(LLMAttacker):
    """A head whose mock script answers {"findings": null} instead of omitting it."""

    name = "null_findings"
    task = "say nothing but return findings as the literal keyword null please."


async def test_null_findings_key_does_not_crash() -> None:
    """A model answering {"findings": null} must not raise TypeError on iteration."""

    llm = MockClient(scripts={"null": {"findings": None}})
    bus = EventBus()
    events: list[Event] = []
    bus.subscribe(events.append)

    async with httpx.AsyncClient() as client:
        findings = await _NullFindingsHead().run(_TARGET, _recon(reachable=True), bus, llm, client)

    assert findings == []
    # The schema validator should surface this, not just the defensive coercion.
    warnings = [event for event in events if event.kind == "head.schema_warning"]
    assert len(warnings) == 1
    assert "findings" in warnings[0].data["errors"][0]
