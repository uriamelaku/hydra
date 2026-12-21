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


def build_orchestrator(settings: Settings, bus: EventBus) -> Orchestrator:
    """Build an Orchestrator from settings, sharing the given event bus."""

    llm = build_client(settings.llm, settings.model, settings.openai_api_key)
    allow_list = load_allow_list(settings.scope_file)
    return Orchestrator(settings, bus, llm, allow_list)
