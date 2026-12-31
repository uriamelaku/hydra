"""Tests for SARIF serialization."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from hydra.core.config import Settings, load_settings
from hydra.core.events import EventBus
from hydra.core.models import Finding, Severity, Target, TargetKind
from hydra.core.run import build_orchestrator
from hydra.report.sarif import build_sarif

_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")
_FINDING = Finding(
    id="example-1",
    title="Example",
    severity=Severity.INFO,
    head="example",
    evidence="Observed",
    proof="Excluded",
    verified=True,
)


def _build(findings: list[Finding]) -> dict[str, Any]:
    return build_sarif(_TARGET, findings, run_mode="openai / gpt-4o", demo=False)


def test_levels_and_locations() -> None:
    levels = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    findings = [replace(_FINDING, severity=severity) for severity in levels]
    log = json.loads(json.dumps(_build(findings)))
    assert log["version"] == "2.1.0"
    results = log["runs"][0]["results"]
    assert [r["level"] for r in results] == list(levels.values())
    for result in results:
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == _TARGET.location


def test_rules_and_optional_details() -> None:
    other = replace(_FINDING, head="other", recommendation="Review", standard="CWE-798")
    run = _build([_FINDING, other, _FINDING])["runs"][0]
    assert run["tool"]["driver"]["rules"] == [{"id": "example"}, {"id": "other"}]
    first, second, _ = run["results"]
    assert "standard" not in first.get("properties", {})
    assert first["message"]["text"] == "Example\nObserved"
    assert second["ruleId"] == "other"
    assert second["properties"]["standard"] == "CWE-798"
    assert second["message"]["text"].endswith("Recommendation: Review")


def test_empty_report() -> None:
    run = _build([])["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


def test_log_states_run_mode_and_flags_demo_runs() -> None:
    real = _build([])["runs"][0]["properties"]
    assert real == {"runMode": "openai / gpt-4o", "demo": False}

    log = build_sarif(_TARGET, [], run_mode="demo (mock model)", demo=True)
    demo = log["runs"][0]["properties"]
    assert demo["demo"] is True
    assert "DEMO MODE" in demo["notice"]


@pytest.fixture
def source_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Target:
    """An empty source directory to scan, with reports going to a temporary folder."""

    monkeypatch.setenv("HYDRA_ENV_FILE", str(tmp_path / "missing.env"))
    monkeypatch.setenv("HYDRA_LLM", "mock")
    monkeypatch.setenv("HYDRA_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("HYDRA_REPORT_FILE", raising=False)
    source = tmp_path / "source"
    source.mkdir()
    return Target(kind=TargetKind.SOURCE, location=str(source))


async def _run(target: Target, settings: Settings) -> None:
    await build_orchestrator(settings, EventBus()).run(target)


async def test_each_run_keeps_its_own_sarif_file(source_target: Target, tmp_path: Path) -> None:
    settings = load_settings(report_format="sarif")
    await _run(source_target, settings)
    [first] = (tmp_path / "reports").iterdir()
    first_content = first.read_bytes()

    await _run(source_target, settings)

    files = list((tmp_path / "reports").iterdir())
    assert len(files) == 2
    assert all(file.suffix == ".sarif" for file in files)
    assert first.read_bytes() == first_content
    assert all(json.loads(file.read_text("utf-8"))["version"] == "2.1.0" for file in files)


async def test_both_formats_share_one_name_per_run(source_target: Target, tmp_path: Path) -> None:
    await _run(source_target, load_settings(report_format="both"))
    files = list((tmp_path / "reports").iterdir())
    assert {file.suffix for file in files} == {".html", ".sarif"}
    assert len({file.stem for file in files}) == 1


async def test_html_stays_the_default_format(source_target: Target, tmp_path: Path) -> None:
    await _run(source_target, load_settings())
    assert [file.suffix for file in (tmp_path / "reports").iterdir()] == [".html"]
