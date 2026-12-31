"""Tests for the eval scorer: a finding must point at the planted bug, not just share a head."""

from __future__ import annotations

from evals.score import PlantedVuln, load_planted, score
from hydra.core.models import Finding, ProofCheck, Severity

_SQLI = PlantedVuln(id="p2", head="injection", description="sqli", match="/api/search")


def _finding(head: str, path: str, missing_header: str | None = None) -> Finding:
    return Finding(
        id=f"{head}-1",
        title="t",
        severity=Severity.HIGH,
        head=head,
        evidence="e",
        proof="p",
        check=ProofCheck(method="GET", path=path, expect_header_missing=missing_header),
        verified=True,
    )


def test_finding_at_the_planted_location_counts() -> None:
    result = score([_SQLI], [_finding("injection", "/api/search?q='")])
    assert result.found == [_SQLI]
    assert not result.missed


def test_same_head_different_bug_does_not_count() -> None:
    wrong = _finding("injection", "/api/login")
    result = score([_SQLI], [wrong])
    assert result.missed == [_SQLI]
    assert result.extra == [wrong]


def test_missing_header_is_matched_on_header_name() -> None:
    headers = PlantedVuln(
        id="p7", head="security_headers", description="d", match="content-security-policy"
    )
    finding = _finding("security_headers", "/", missing_header="content-security-policy")
    assert score([headers], [finding]).found == [headers]


def test_every_planted_entry_has_a_match_key() -> None:
    assert all(vuln.match for vuln in load_planted())
