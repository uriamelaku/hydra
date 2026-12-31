"""Tests for the chainer, driven by the mock model."""

from __future__ import annotations

from typing import Any

from hydra.chaining import Chainer
from hydra.chaining.chainer import severity_score
from hydra.core.events import Event, EventBus
from hydra.core.models import Chain, Finding, Severity
from hydra.llm.mock_client import MockClient


def _finding(
    finding_id: str,
    title: str,
    severity: Severity = Severity.HIGH,
    evidence: str = "",
    verified: bool = True,
) -> Finding:
    return Finding(
        id=finding_id,
        title=title,
        severity=severity,
        head="h",
        evidence=evidence,
        proof="",
        verified=verified,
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


def test_prompt_gives_the_model_severity_and_evidence_per_finding() -> None:
    """A model asked to chain by title alone has nothing to reason over but wording."""

    findings = [_finding("a-1", "leak", Severity.CRITICAL, evidence="dumped the users table")]

    prompt = Chainer(EventBus())._prompt(findings)

    assert "[critical]" in prompt
    assert "dumped the users table" in prompt


async def test_chains_are_ranked_by_combined_severity_descending() -> None:
    findings = [
        _finding("low-1", "x", Severity.LOW),
        _finding("low-2", "y", Severity.LOW),
        _finding("crit-1", "z", Severity.CRITICAL),
        _finding("crit-2", "w", Severity.CRITICAL),
    ]
    # Scripted out of order: the weak chain is listed first.
    scripts = {
        "combine": {
            "chains": [
                {"narrative": "weak", "finding_ids": ["low-1", "low-2"]},
                {"narrative": "severe", "finding_ids": ["crit-1", "crit-2"]},
            ]
        }
    }

    chains = await Chainer(EventBus()).chain(findings, MockClient(scripts))

    assert [c.narrative for c in chains] == ["severe", "weak"]
    assert severity_score(chains[0]) > severity_score(chains[1])


async def test_duplicate_finding_sets_are_deduped() -> None:
    findings = [_finding("a-1", "x"), _finding("b-1", "y")]
    scripts = {
        "combine": {
            "chains": [
                {"narrative": "first wording", "finding_ids": ["a-1", "b-1"]},
                {"narrative": "same pair, reworded", "finding_ids": ["b-1", "a-1"]},
            ]
        }
    }

    chains = await Chainer(EventBus()).chain(findings, MockClient(scripts))

    assert len(chains) == 1
    assert chains[0].narrative == "first wording"


def test_severity_score_sums_member_ranks() -> None:
    chain = Chain(
        narrative="n",
        findings=[_finding("a-1", "x", Severity.HIGH), _finding("b-1", "y", Severity.LOW)],
    )

    assert severity_score(chain) > 0
    weaker = Chain(
        narrative="n",
        findings=[_finding("c-1", "x", Severity.INFO), _finding("d-1", "y", Severity.INFO)],
    )
    assert severity_score(chain) > severity_score(weaker)


class _RecordingClient(MockClient):
    """A mock model that remembers every prompt it was sent."""

    def __init__(self, scripts: dict[str, dict[str, Any]]) -> None:
        super().__init__(scripts)
        self.prompts: list[str] = []

    async def complete(self, *, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        self.prompts.append(user)
        return await super().complete(system=system, user=user, schema=schema)


async def test_unverified_finding_never_reaches_the_model_or_a_chain() -> None:
    findings = [
        _finding("a-1", "real one"),
        _finding("b-1", "real two"),
        _finding("auth-1", "Missing Authentication", verified=False),
    ]
    scripts = {
        "combine": {
            "chains": [
                {"narrative": "uses a false alarm", "finding_ids": ["a-1", "auth-1"]},
                {"narrative": "real", "finding_ids": ["a-1", "b-1"]},
            ]
        }
    }
    llm = _RecordingClient(scripts)

    chains = await Chainer(EventBus()).chain(findings, llm)

    assert [chain.narrative for chain in chains] == ["real"]
    assert len(llm.prompts) == 1
    assert "Missing Authentication" not in llm.prompts[0]


async def test_model_is_not_asked_when_only_one_finding_is_verified() -> None:
    findings = [_finding("a-1", "real"), _finding("auth-1", "false alarm", verified=False)]
    llm = _RecordingClient({})

    assert await Chainer(EventBus()).chain(findings, llm) == []
    assert llm.prompts == []
