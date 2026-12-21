"""Settings for a Hydra run.

All configuration and environment reading happens here, so no other module has
to know about environment variables. Secrets (the API key) are read from the
environment and never hardcoded.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# The two model layers Hydra can run with. "mock" is free and used for
# development and tests; "openai" talks to the real API.
LLM_MOCK = "mock"
LLM_OPENAI = "openai"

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
    openai_api_key: str
    scope_file: str
    report_file: str
    dashboard_host: str
    dashboard_port: int


def load_settings() -> Settings:
    """Build Settings from environment variables, applying sane defaults."""

    return Settings(
        llm=os.environ.get("HYDRA_LLM", LLM_MOCK),
        model=os.environ.get("HYDRA_MODEL", _DEFAULT_MODEL),
        openai_api_key=os.environ.get("OPENAI_API_KEY", ""),
        scope_file=os.environ.get("HYDRA_SCOPE_FILE", _DEFAULT_SCOPE_FILE),
        report_file=os.environ.get("HYDRA_REPORT_FILE", _DEFAULT_REPORT_FILE),
        dashboard_host=os.environ.get("HYDRA_DASHBOARD_HOST", _DEFAULT_DASHBOARD_HOST),
        dashboard_port=int(os.environ.get("HYDRA_DASHBOARD_PORT", _DEFAULT_DASHBOARD_PORT)),
    )
