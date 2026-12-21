"""Tests for deduplicating findings that share the same reproducible proof."""

from __future__ import annotations

from hydra.core.dedup import dedupe_by_check
from hydra.core.models import Finding, ProofCheck, Severity


def _finding(finding_id: str, head: str, check: ProofCheck | None) -> Finding:
    return Finding(
        id=finding_id,
        title=f"finding {finding_id}",
        severity=Severity.MEDIUM,
        head=head,
        evidence="evidence",
        proof="proof",
        check=check,
    )


def test_two_heads_reporting_the_same_check_are_deduplicated() -> None:
    check = ProofCheck(method="GET", path="/config.json", expect_status=200)
    findings = [
        _finding("a-1", "auth", check),
        _finding("secrets-1", "secrets", check),
    ]

    deduped = dedupe_by_check(findings)

    assert len(deduped) == 1
    assert deduped[0].id == "a-1"  # first occurrence wins


def test_distinct_checks_are_both_kept() -> None:
    findings = [
        _finding("a-1", "auth", ProofCheck(method="GET", path="/a", expect_status=200)),
        _finding("b-1", "secrets", ProofCheck(method="GET", path="/b", expect_status=200)),
    ]

    assert len(dedupe_by_check(findings)) == 2


def test_findings_without_a_check_are_all_kept() -> None:
    findings = [_finding("a-1", "auth", None), _finding("b-1", "secrets", None)]

    assert len(dedupe_by_check(findings)) == 2
