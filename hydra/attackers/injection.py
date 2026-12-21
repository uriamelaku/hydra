"""The injection head — SQL and command injection."""

from __future__ import annotations

from hydra.attackers.base import LLMAttacker


class InjectionAttacker(LLMAttacker):
    """Head specialized in SQL and command injection."""

    name = "injection"
    system = (
        "You are a careful web application security tester. You focus only on "
        "injection flaws (SQL and command injection). You propose issues to test, "
        "each with concrete evidence and a reproducible proof. You never invent "
        "results."
    )
    task = "Propose SQL injection and command injection issues to test."
