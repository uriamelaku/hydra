"""Tests for hydra.llm.usage.UsageTracker."""

from __future__ import annotations

from hydra.llm.usage import UsageRecord, UsageTracker


def test_total_tokens_sums_prompt_and_completion() -> None:
    tracker = UsageTracker()
    tracker.record(UsageRecord("openai", "gpt-4o", 100, 20))
    tracker.record(UsageRecord("openai", "gpt-4o", 50, 10))

    assert tracker.total_tokens() == 180
    assert tracker.total_tokens(provider="openai", model="gpt-4o") == 180
    assert tracker.total_tokens(provider="anthropic") == 0


def test_estimated_cost_uses_configured_prices() -> None:
    tracker = UsageTracker(prices={("openai", "gpt-4o"): (0.01, 0.04)})
    tracker.record(UsageRecord("openai", "gpt-4o", 1000, 500))

    # (1000 * 0.01 + 500 * 0.04) / 1000
    assert tracker.estimated_cost() == 0.03


def test_estimated_cost_is_none_without_any_matching_price() -> None:
    tracker = UsageTracker()
    tracker.record(UsageRecord("openai", "gpt-4o", 100, 20))

    assert tracker.estimated_cost() is None


def test_summary_groups_by_provider_and_model_and_retains_unpriced() -> None:
    tracker = UsageTracker(prices={("openai", "gpt-4o"): (0.01, 0.04)})
    tracker.record(UsageRecord("openai", "gpt-4o", 100, 20))
    tracker.record(UsageRecord("anthropic", "claude-sonnet-4-6", 50, 10))

    summary = tracker.summary()

    assert summary["openai"]["gpt-4o"]["requests"] == 1
    assert summary["openai"]["gpt-4o"]["total_tokens"] == 120
    assert summary["openai"]["gpt-4o"]["estimated_cost"] is not None
    assert summary["anthropic"]["claude-sonnet-4-6"]["estimated_cost"] is None
