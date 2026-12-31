"""Tests for settings loading: .env support, validation and per-run report paths."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from hydra.core.config import ConfigError, load_settings

_HYDRA_VARS = (
    "HYDRA_LLM",
    "HYDRA_MODEL",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "HYDRA_REPORT_FILE",
    "HYDRA_REPORT_DIR",
    "HYDRA_PRICE_INPUT_PER_1K",
    "HYDRA_PRICE_OUTPUT_PER_1K",
)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Clear Hydra variables and point HYDRA_ENV_FILE at an empty temp .env."""

    for name in _HYDRA_VARS:
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env"
    monkeypatch.setenv("HYDRA_ENV_FILE", str(env_file))
    return env_file


def test_defaults_to_demo_mode(clean_env: Path) -> None:
    settings = load_settings()
    assert settings.is_demo
    assert "demo" in settings.run_mode


def test_reads_provider_and_key_from_env_file(clean_env: Path) -> None:
    clean_env.write_text("HYDRA_LLM=anthropic\nANTHROPIC_API_KEY='test-key'  # comment\n")
    settings = load_settings()
    assert settings.llm == "anthropic"
    assert settings.api_key == "test-key"
    assert not settings.is_demo


def test_real_environment_overrides_env_file(
    clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_env.write_text("HYDRA_LLM=openai\n")
    monkeypatch.setenv("HYDRA_LLM", "mock")
    assert load_settings().is_demo


def test_real_provider_without_key_fails_loudly(clean_env: Path) -> None:
    clean_env.write_text("HYDRA_LLM=openai\n")
    with pytest.raises(ConfigError, match="OPENAI_API_KEY"):
        load_settings()


def test_unknown_provider_fails_loudly(clean_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HYDRA_LLM", "gemini")
    with pytest.raises(ConfigError, match="gemini"):
        load_settings()


def test_each_run_gets_its_own_report_file(clean_env: Path) -> None:
    settings = load_settings()
    first = settings.report_path_for_new_run(datetime(2026, 1, 1, 9, 0, 0))
    second = settings.report_path_for_new_run(datetime(2026, 1, 1, 9, 0, 1))
    assert first != second
    assert first.parent == Path("reports")


def test_runs_in_the_same_second_get_separate_files(clean_env: Path) -> None:
    settings = load_settings()
    first = settings.sarif_path_for_new_run(datetime(2026, 1, 1, 9, 0, 0, 1))
    second = settings.sarif_path_for_new_run(datetime(2026, 1, 1, 9, 0, 0, 2))
    assert first != second


def test_explicit_report_file_is_respected(
    clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYDRA_REPORT_FILE", "out/fixed.html")
    assert load_settings().report_path_for_new_run() == Path("out/fixed.html")
    assert load_settings().sarif_path_for_new_run() == Path("out/fixed.sarif")


def test_html_report_cannot_take_a_sarif_file_name(
    clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYDRA_REPORT_FILE", "out/fixed.sarif")
    assert load_settings("sarif").sarif_path_for_new_run() == Path("out/fixed.sarif")
    with pytest.raises(ConfigError, match="HYDRA_REPORT_FILE"):
        load_settings("both")


def test_prices_are_parsed(clean_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HYDRA_PRICE_INPUT_PER_1K", "0.003")
    monkeypatch.setenv("HYDRA_PRICE_OUTPUT_PER_1K", "0.015")
    settings = load_settings()
    assert settings.price_input_per_1k == 0.003
    assert settings.price_output_per_1k == 0.015


def test_non_numeric_price_fails_loudly(clean_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HYDRA_PRICE_INPUT_PER_1K", "cheap")
    with pytest.raises(ConfigError, match="HYDRA_PRICE_INPUT_PER_1K"):
        load_settings()
