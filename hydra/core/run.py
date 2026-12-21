"""Shared wiring for building a run, used by both the CLI and the dashboard.

Keeping this in one place means the two entry points build the orchestrator the
same way, with the same model and scope.
"""

from __future__ import annotations

from hydra.core.config import Settings
from hydra.core.events import EventBus
from hydra.core.orchestrator import Orchestrator
from hydra.core.scope import load_allow_list
from hydra.llm import build_client
from hydra.llm.cache import CachingLLMClient, FileCache
from hydra.llm.usage import UsageTracker


def build_orchestrator(settings: Settings, bus: EventBus) -> Orchestrator:
    """Build an Orchestrator from settings, sharing the given event bus."""

    usage_tracker = UsageTracker(prices=_price_table(settings))
    llm = build_client(settings.llm, settings.model, settings.api_key, usage_tracker)
    if settings.cache_file:
        llm = CachingLLMClient(llm, FileCache(settings.cache_file))
    allow_list = load_allow_list(settings.scope_file)
    return Orchestrator(settings, bus, llm, allow_list, usage_tracker)


def _price_table(settings: Settings) -> dict[tuple[str, str], tuple[float, float]]:
    """Return the configured per-1K-token prices for the active model, if both are set."""

    if settings.price_input_per_1k is None or settings.price_output_per_1k is None:
        return {}
    rates = (settings.price_input_per_1k, settings.price_output_per_1k)
    return {(settings.llm, settings.model): rates}
