"""Tests for hydra.llm.prompts, including auto-registration by heads and the chainer."""

from __future__ import annotations

import pytest

from hydra.attackers import default_heads
from hydra.attackers.base import LLMAttacker
from hydra.chaining import Chainer
from hydra.core.events import EventBus
from hydra.llm.prompts import PROMPT_REGISTRY, PromptRegistry, PromptTemplate


def test_rejects_blank_version() -> None:
    with pytest.raises(ValueError):
        PromptTemplate(system="s", user="u", version="  ")


def test_register_and_get_latest() -> None:
    registry = PromptRegistry()
    registry.register("demo", PromptTemplate(system="s1", user="u1", version="v1"))
    registry.register("demo", PromptTemplate(system="s2", user="u2", version="v2"))

    assert registry.get("demo").version == "v2"
    assert registry.get("demo", version="v1").system == "s1"
    assert registry.list_versions("demo") == ["v1", "v2"]


def test_reregistering_a_version_replaces_it_and_stays_latest() -> None:
    registry = PromptRegistry()
    registry.register("demo", PromptTemplate(system="s1", user="u1", version="v1"))
    registry.register("demo", PromptTemplate(system="s2", user="u2", version="v1"))

    assert registry.get("demo").system == "s2"
    assert registry.list_versions("demo") == ["v1"]


def test_every_default_head_and_the_chainer_are_registered() -> None:
    """Constructing every LLM-driven head and the chainer populates the registry.

    Deterministic heads (e.g. security_headers) never ask the model anything,
    so they have no (system, task) prompt to register.
    """

    for head in default_heads():
        if not isinstance(head, LLMAttacker):
            continue
        template = PROMPT_REGISTRY.get(head.name)
        assert template.system == head.system
        assert template.user == head.task

    Chainer(EventBus())
    assert "chainer" in PROMPT_REGISTRY.list_names()
