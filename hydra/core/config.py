"""Settings for a Hydra run.

All configuration and environment reading happens here, so no other module has
to know about environment variables. Secrets (the API key) are read from the
environment and never hardcoded.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# The model layers Hydra can run with. "mock" is free and used for
# development and tests; "openai" and "anthropic" talk to the real APIs.
LLM_MOCK = "mock"
LLM_OPENAI = "openai"
LLM_ANTHROPIC = "anthropic"

# Which environment variable holds the key for each real provider.
_API_KEY_ENV_VAR = {LLM_OPENAI: "OPENAI_API_KEY", LLM_ANTHROPIC: "ANTHROPIC_API_KEY"}

_DEFAULT_MODEL = "gpt-4o"
_DEFAULT_SCOPE_FILE = "targets.yaml"
_DEFAULT_REPORT_FILE = "reports/report.html"
_DEFAULT_DASHBOARD_HOST = "127.0.0.1"
_DEFAULT_DASHBOARD_PORT = 8000


@dataclass(frozen=True, slots=True)
class Settings:
    """Everything a run needs to know, loaded once at startup."""

    llm: str
    model: str
    api_key: str
    scope_file: str
    report_file: str
    dashboard_host: str
    dashboard_port: int
    cache_file: str


def load_settings() -> Settings:
    """Build Settings from environment variables, applying sane defaults.

    The key is read from whichever environment variable matches `HYDRA_LLM`
    (`OPENAI_API_KEY` or `ANTHROPIC_API_KEY`), so switching providers never
    requires touching this function, only the `HYDRA_LLM` value itself.
    """

    llm = os.environ.get("HYDRA_LLM", LLM_MOCK)
    key_env_var = _API_KEY_ENV_VAR.get(llm, "")
    return Settings(
        llm=llm,
        model=os.environ.get("HYDRA_MODEL", _DEFAULT_MODEL),
        api_key=os.environ.get(key_env_var, "") if key_env_var else "",
        scope_file=os.environ.get("HYDRA_SCOPE_FILE", _DEFAULT_SCOPE_FILE),
        report_file=os.environ.get("HYDRA_REPORT_FILE", _DEFAULT_REPORT_FILE),
        dashboard_host=os.environ.get("HYDRA_DASHBOARD_HOST", _DEFAULT_DASHBOARD_HOST),
        dashboard_port=int(os.environ.get("HYDRA_DASHBOARD_PORT", _DEFAULT_DASHBOARD_PORT)),
        # Unset by default: a head judges a live target, so silently reusing a
        # stale answer is never the default. Set only to avoid re-paying for
        # identical calls while developing against a real model.
        cache_file=os.environ.get("HYDRA_CACHE_FILE", ""),
    )
