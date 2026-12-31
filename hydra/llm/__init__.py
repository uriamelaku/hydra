"""The model layer. Only this package imports a model provider's own SDK."""

from hydra.llm.client import LLMClient
from hydra.llm.mock_client import MockClient
from hydra.llm.usage import UsageTracker

__all__ = ["LLMClient", "MockClient", "build_client"]


def build_client(
    llm: str, model: str, api_key: str, usage_tracker: UsageTracker | None = None
) -> LLMClient:
    """Return the configured LLM client. Swapping models happens here only.

    `llm` is "mock" (free, for development and tests), "openai" or "anthropic".
    `usage_tracker`, if given, records real token usage; the mock client never
    uses it, since it never calls a real API.
    """

    from hydra.core.config import LLM_ANTHROPIC, LLM_MOCK, LLM_OPENAI

    if llm == LLM_MOCK:
        from hydra.llm.mock_scripts import DEMO_SCRIPTS

        return MockClient(scripts=DEMO_SCRIPTS)
    if llm == LLM_OPENAI:
        from hydra.llm.openai_client import OpenAIClient

        return OpenAIClient(model=model, api_key=api_key, usage_tracker=usage_tracker)
    if llm == LLM_ANTHROPIC:
        from hydra.llm.anthropic_client import AnthropicClient

        return AnthropicClient(model=model, api_key=api_key, usage_tracker=usage_tracker)
    raise ValueError(f"unknown LLM layer: {llm!r}")
