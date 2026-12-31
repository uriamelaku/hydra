"""The secrets head — credentials and keys exposed to clients."""

from __future__ import annotations

from hydra.attackers.base import LLMAttacker


class SecretsAttacker(LLMAttacker):
    """Head specialized in exposed secrets and credential leaks."""

    name = "secrets"
    system = (
        "You are a careful web application security tester. You focus only on "
        "exposed secrets: API keys or tokens shipped to the client, in JavaScript "
        "or responses. You propose issues to test, each with concrete evidence and "
        "a reproducible proof. You never invent results."
    )
    task = "Propose exposed secrets and credential leak issues to test."
    guidance = (
        "A sampled secret may appear masked (for example 'sk_live_<redacted>'). Set "
        "'expect_contains' to the recognizable, non-masked prefix of the credential "
        "(for example 'sk_live_' or 'AKIA'), never the masked placeholder, so the "
        "proof matches the real, unmasked value the target still serves."
    )
    prompt_version = "v2"
