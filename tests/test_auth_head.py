"""Tests for the auth head, driven by the mock model (no network, no API)."""

from __future__ import annotations

import httpx

from hydra.attackers.auth import AuthAttacker
from hydra.core.events import EventBus
from hydra.core.models import Severity, Target, TargetKind
from hydra.llm.mock_client import MockClient
from hydra.llm.mock_scripts import DEMO_SCRIPTS
from hydra.recon.fingerprint import Fingerprint
from hydra.recon.result import ReconResult


def _recon(reachable: bool) -> ReconResult:
    return ReconResult(fingerprint=Fingerprint(reachable=reachable), paths=["/login"])


def test_applies_only_when_target_reachable() -> None:
    head = AuthAttacker()
    assert head.applies_to(_recon(reachable=True))
    assert not head.applies_to(_recon(reachable=False))


async def test_auth_head_produces_structured_findings() -> None:
    head = AuthAttacker()
    target = Target(kind=TargetKind.WEB, location="http://localhost:3000")
    llm = MockClient(scripts=DEMO_SCRIPTS)

    async with httpx.AsyncClient() as client:
        findings = await head.run(target, _recon(reachable=True), EventBus(), llm, client)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.head == "auth"
    assert finding.severity is Severity.HIGH
    assert finding.verified is False
    assert "access control" in finding.title.lower()
