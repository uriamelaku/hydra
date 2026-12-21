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
