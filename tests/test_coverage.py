"""Tests for coverage tracking: what a run checked, and what it must admit it did not."""

from __future__ import annotations

from typing import Any

from hydra.attackers import default_heads
from hydra.core.events import Event
from hydra.report.coverage import Coverage, CoverageStatus, CoverageTracker

_INJECTION = "SQL and command injection"
_SOURCE_SECRETS = "Secrets in source code"


def _coverage_after(*events: tuple[str, dict[str, Any]]) -> Coverage:
    """Return the coverage after a run that emitted these events."""

    tracker = CoverageTracker()
    for kind, data in events:
        tracker(Event(kind=kind, message="", data=data))
    return tracker.coverage()


def _status(coverage: Coverage, label: str) -> CoverageStatus:
    return next(item.status for item in coverage.classes if item.label == label)


def _fact(coverage: Coverage, name: str) -> str:
    return next(fact.value for fact in coverage.facts if fact.name == name)


def test_finished_head_is_checked_and_other_target_kinds_do_not_apply() -> None:
    coverage = _coverage_after(
        ("recon.fingerprint.done", {}),
        ("run.heads", {"heads": ["injection"]}),
        ("head.started", {"head": "injection"}),
        ("head.done", {"head": "injection", "count": 0}),
    )

    assert _status(coverage, _INJECTION) is CoverageStatus.CHECKED
    assert _status(coverage, "Security headers") is CoverageStatus.NOT_APPLICABLE
    assert _status(coverage, _SOURCE_SECRETS) is CoverageStatus.NOT_APPLICABLE


def test_every_default_head_is_listed_even_when_the_run_never_reached_it() -> None:
    not_run = _coverage_after(("scope.refused", {}))
    all_run = _coverage_after(
        *(("head.done", {"head": head.name, "count": 0}) for head in default_heads())
    )
    assert [item.label for item in all_run.classes] == [item.label for item in not_run.classes]
    assert _status(not_run, "Security misconfiguration") is CoverageStatus.NOT_CHECKED


def test_unfinished_head_is_not_checked() -> None:
    coverage = _coverage_after(
        ("recon.fingerprint.done", {}), ("head.started", {"head": "injection"})
    )
    assert _status(coverage, _INJECTION) is CoverageStatus.NOT_CHECKED


def test_unusable_model_answer_is_not_checked() -> None:
    coverage = _coverage_after(
        ("recon.fingerprint.done", {}),
        ("head.schema_warning", {"head": "injection"}),
        ("head.done", {"head": "injection", "count": 0}),
    )
    assert _status(coverage, _INJECTION) is CoverageStatus.NOT_CHECKED


def test_unreachable_target_is_not_checked() -> None:
    coverage = _coverage_after(("recon.fingerprint.unreachable", {}), ("run.heads", {"heads": []}))

    assert coverage.count(CoverageStatus.CHECKED) == 0
    assert _status(coverage, _INJECTION) is CoverageStatus.NOT_CHECKED


def test_source_scan_that_found_no_files_is_not_checked() -> None:
    coverage = _coverage_after(
        ("recon.source.done", {"count": 0}), ("head.done", {"head": "source_secrets", "count": 0})
    )
    assert _status(coverage, _SOURCE_SECRETS) is CoverageStatus.NOT_CHECKED


def test_refused_run_checked_nothing() -> None:
    coverage = _coverage_after(("scope.refused", {}))
    assert coverage.count(CoverageStatus.NOT_CHECKED) == len(coverage.classes)


def test_a_new_head_appears_without_being_listed() -> None:
    coverage = _coverage_after(("head.done", {"head": "open_redirect", "count": 0}))
    assert _status(coverage, "open redirect") is CoverageStatus.CHECKED


def test_limits_and_skipped_files_are_never_assumed() -> None:
    silent = _coverage_after(("recon.source.done", {"count": 3}))
    assert _fact(silent, "Limits reached") == "not reported by this scan"
    assert _fact(silent, "Files skipped") == "not reported by this scan"

    announced = _coverage_after(
        ("recon.source.done", {"count": 3, "limits": ["2000 files"], "skipped_files": 7})
    )
    assert _fact(announced, "Limits reached") == "2000 files"
    assert _fact(announced, "Files skipped") == "7"


def test_a_silent_stage_is_named_next_to_the_reported_ones() -> None:
    coverage = _coverage_after(("recon.crawl.done", {"limits": []}), ("recon.sample.done", {}))
    assert _fact(coverage, "Limits reached") == (
        "none (response sampling: not reported by this scan)"
    )


def test_refused_hosts_are_listed_once() -> None:
    blocked = ("scope.request_blocked", {"url": "http://evil.example/a?token=1"})
    assert _fact(_coverage_after(blocked, blocked), "Hosts refused") == "evil.example"
