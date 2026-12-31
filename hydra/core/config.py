"""Settings for a Hydra run.

All configuration and environment reading happens here, so no other module has
to know about environment variables. Secrets (the API key) are read from the
environment, or from a local `.env` file, and never hardcoded.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

# The model layers Hydra can run with. "mock" is free and used for
# development and tests; "openai" and "anthropic" talk to the real APIs.
LLM_MOCK = "mock"
LLM_OPENAI = "openai"
LLM_ANTHROPIC = "anthropic"
KNOWN_LLMS = (LLM_MOCK, LLM_OPENAI, LLM_ANTHROPIC)

# Which environment variable holds the key for each real provider.
_API_KEY_ENV_VAR = {LLM_OPENAI: "OPENAI_API_KEY", LLM_ANTHROPIC: "ANTHROPIC_API_KEY"}

# The report formats a run can write. "both" writes HTML and SARIF side by side.
FORMAT_HTML = "html"
FORMAT_SARIF = "sarif"
FORMAT_BOTH = "both"
KNOWN_REPORT_FORMATS = (FORMAT_HTML, FORMAT_SARIF, FORMAT_BOTH)

_SARIF_SUFFIX = ".sarif"

_DEFAULT_MODEL = "gpt-4o"
_DEFAULT_SCOPE_FILE = "targets.yaml"
_DEFAULT_REPORT_DIR = "reports"
_DEFAULT_DASHBOARD_HOST = "127.0.0.1"
_DEFAULT_DASHBOARD_PORT = 8000
_DEFAULT_ENV_FILE = ".env"

# How long any single HTTP request to a target may take, in seconds.
REQUEST_TIMEOUT_SECONDS = 10.0

# Shown on every report and run banner produced with the mock model, so a
# scripted demo can never be mistaken for a real assessment.
DEMO_MODE_NOTICE = (
    "DEMO MODE: findings come from scripted mock model responses, "
    "not a real model. This is not a security assessment."
)


class ConfigError(ValueError):
    """Raised when the configuration cannot produce a valid run."""


@dataclass(frozen=True, slots=True)
class Settings:
    """Everything a run needs to know, loaded once at startup."""

    llm: str
    model: str
    api_key: str
    scope_file: str
    #: Explicit report path. Empty means "a new timestamped file per run".
    report_file: str
    report_dir: str
    dashboard_host: str
    dashboard_port: int
    cache_file: str
    #: USD per 1,000 tokens, used for cost estimates. None if not configured.
    price_input_per_1k: float | None = None
    price_output_per_1k: float | None = None
    report_format: str = FORMAT_HTML

    @property
    def is_demo(self) -> bool:
        """True when the run uses scripted mock responses instead of a real model."""

        return self.llm == LLM_MOCK

    @property
    def run_mode(self) -> str:
        """Human-readable label for the model layer, printed on reports."""

        return "demo (mock model)" if self.is_demo else f"{self.llm} / {self.model}"

    @property
    def writes_html(self) -> bool:
        """True when this run should save an HTML report."""

        return self.report_format in (FORMAT_HTML, FORMAT_BOTH)

    @property
    def writes_sarif(self) -> bool:
        """True when this run should save a SARIF log."""

        return self.report_format in (FORMAT_SARIF, FORMAT_BOTH)

    def report_path_for_new_run(self, now: datetime | None = None) -> Path:
        """Return where this run's HTML report goes, never overwriting an earlier run.

        The timestamp includes microseconds so that runs started within the
        same second (parallel CI jobs, for example) still get separate files.
        """

        if self.report_file:
            return Path(self.report_file)
        stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S-%f")
        return Path(self.report_dir) / f"report-{stamp}.html"

    def sarif_path_for_new_run(self, now: datetime | None = None) -> Path:
        """Return where this run's SARIF log goes: beside the HTML report, same name."""

        return self.report_path_for_new_run(now).with_suffix(_SARIF_SUFFIX)


def load_env_file(path: str = _DEFAULT_ENV_FILE) -> None:
    """Copy KEY=VALUE lines from a `.env` file into the environment.

    Variables already set in the real environment win, so a shell export
    always overrides the file. A missing file is fine: `.env` is optional.
    """

    env_path = Path(path)
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.split(" #", 1)[0].strip().strip("'\"")
        os.environ.setdefault(key.strip(), value)


def load_settings(report_format: str = FORMAT_HTML) -> Settings:
    """Build Settings from `.env` and environment variables, then validate them.

    The key is read from whichever environment variable matches `HYDRA_LLM`
    (`OPENAI_API_KEY` or `ANTHROPIC_API_KEY`), so switching providers never
    requires touching this function, only the `HYDRA_LLM` value itself.
    `report_format` comes from the command line, not the environment.
    """

    load_env_file(os.environ.get("HYDRA_ENV_FILE", _DEFAULT_ENV_FILE))
    llm = os.environ.get("HYDRA_LLM", LLM_MOCK).strip().lower()
    key_env_var = _API_KEY_ENV_VAR.get(llm, "")
    settings = Settings(
        llm=llm,
        model=os.environ.get("HYDRA_MODEL", _DEFAULT_MODEL),
        api_key=os.environ.get(key_env_var, "") if key_env_var else "",
        scope_file=os.environ.get("HYDRA_SCOPE_FILE", _DEFAULT_SCOPE_FILE),
        report_file=os.environ.get("HYDRA_REPORT_FILE", ""),
        report_dir=os.environ.get("HYDRA_REPORT_DIR", _DEFAULT_REPORT_DIR),
        dashboard_host=os.environ.get("HYDRA_DASHBOARD_HOST", _DEFAULT_DASHBOARD_HOST),
        dashboard_port=int(os.environ.get("HYDRA_DASHBOARD_PORT", _DEFAULT_DASHBOARD_PORT)),
        # Unset by default: a head judges a live target, so silently reusing a
        # stale answer is never the default. Set only to avoid re-paying for
        # identical calls while developing against a real model.
        cache_file=os.environ.get("HYDRA_CACHE_FILE", ""),
        price_input_per_1k=_optional_float("HYDRA_PRICE_INPUT_PER_1K"),
        price_output_per_1k=_optional_float("HYDRA_PRICE_OUTPUT_PER_1K"),
        report_format=report_format,
    )
    validate_settings(settings)
    return settings


def validate_settings(settings: Settings) -> None:
    """Fail early on a configuration that would silently run the wrong thing."""

    if settings.llm not in KNOWN_LLMS:
        raise ConfigError(f"HYDRA_LLM={settings.llm!r} is not one of {', '.join(KNOWN_LLMS)}")
    if not settings.is_demo and not settings.api_key:
        raise ConfigError(
            f"HYDRA_LLM={settings.llm} needs {_API_KEY_ENV_VAR[settings.llm]} to be set "
            "(in the environment or in .env)"
        )
    if settings.report_format not in KNOWN_REPORT_FORMATS:
        raise ConfigError(
            f"report format {settings.report_format!r} is not one of "
            f"{', '.join(KNOWN_REPORT_FORMATS)}"
        )
    if settings.writes_html and Path(settings.report_file).suffix == _SARIF_SUFFIX:
        raise ConfigError(
            f"HYDRA_REPORT_FILE={settings.report_file!r} names a SARIF file, "
            "but this run also writes an HTML report there"
        )


def _optional_float(name: str) -> float | None:
    """Read a float environment variable, or None when it is unset or empty."""

    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError as error:
        raise ConfigError(f"{name}={raw!r} is not a number") from error
