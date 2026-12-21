"""Tests for the shared attacker mechanics: parsing a raw model item."""

from __future__ import annotations

from hydra.attackers.base import to_finding


def test_to_finding_parses_headers_and_json_body() -> None:
    raw = {
        "title": "t",
        "severity": "high",
        "evidence": "e",
        "proof": "p",
        "check": {
            "method": "post",
            "path": "/x",
            "headers": {"Authorization": "Bearer abc"},
            "json_body": {"amount": -1},
        },
    }

    finding = to_finding("auth", raw, 1)

    assert finding.check is not None
    assert finding.check.method == "POST"
    assert finding.check.headers == {"Authorization": "Bearer abc"}
    assert finding.check.json_body == {"amount": -1}


def test_to_finding_handles_missing_check() -> None:
    finding = to_finding("auth", {"title": "t"}, 1)
    assert finding.check is None


def test_to_finding_ignores_malformed_headers_and_body() -> None:
    raw = {"check": {"path": "/x", "headers": "not a dict", "json_body": "not a dict either"}}
    finding = to_finding("auth", raw, 1)
    assert finding.check is not None
    assert finding.check.headers is None
    assert finding.check.json_body is None
