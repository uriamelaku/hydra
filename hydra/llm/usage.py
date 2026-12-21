"""Token accounting for real model calls, grouped by provider and model.

Every real API call costs money; the mock client costs nothing and is never
tracked. A single `UsageTracker` can be handed to both `OpenAIClient` and
`AnthropicClient`, so a run's total spend is visible regardless of which
provider did the work — useful both while developing against the real APIs
and for anyone reading the final report who wants to know what a run cost.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TypedDict

_Prices = Mapping[tuple[str, str], tuple[float, float]]


@dataclass(frozen=True)
class UsageRecord:
    """One provider response, timestamped in UTC by default."""

    provider: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


class _Totals(TypedDict):
    requests: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    estimated_cost: float | None


class UsageTracker:
    """Track response usage and group it by provider and model."""

    def __init__(self, prices: _Prices | None = None) -> None:
        self._prices = dict(prices or {})
        self._records: list[UsageRecord] = []

    def record(self, record: UsageRecord) -> None:
        """Append one response to the tracker."""

        self._records.append(record)

    def _matching(self, provider: str | None, model: str | None) -> Iterator[UsageRecord]:
        for item in self._records:
            if (provider is None or provider == item.provider) and (
                model is None or model == item.model
            ):
                yield item

    def total_tokens(self, provider: str | None = None, model: str | None = None) -> int:
        """Sum input and output tokens, including unpriced requests."""

        return sum(r.prompt_tokens + r.completion_tokens for r in self._matching(provider, model))

    def _cost(self, item: UsageRecord, prices: _Prices) -> float | None:
        rates = prices.get((item.provider, item.model))
        if rates is None:
            return None
        return (item.prompt_tokens * rates[0] + item.completion_tokens * rates[1]) / 1000

    def estimated_cost(
        self,
        prices: _Prices | None = None,
        *,
        provider: str | None = None,
        model: str | None = None,
    ) -> float | None:
        """Sum priced records only. Return None if no selected record has a price."""

        table = self._prices if prices is None else prices
        total = None
        for item in self._matching(provider, model):
            cost = self._cost(item, table)
            if cost is not None:
                total = (total or 0.0) + cost
        return total

    def summary(self, prices: _Prices | None = None) -> dict[str, dict[str, _Totals]]:
        """Return per-provider, per-model counts and costs, retaining unpriced models."""

        table = self._prices if prices is None else prices
        result: dict[str, dict[str, _Totals]] = {}
        for item in self._records:
            totals = result.setdefault(item.provider, {}).setdefault(
                item.model,
                {
                    "requests": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "estimated_cost": None,
                },
            )
            totals["requests"] += 1
            totals["prompt_tokens"] += item.prompt_tokens
            totals["completion_tokens"] += item.completion_tokens
            totals["total_tokens"] += item.prompt_tokens + item.completion_tokens
            cost = self._cost(item, table)
            if cost is not None:
                totals["estimated_cost"] = (totals["estimated_cost"] or 0.0) + cost
        return result
