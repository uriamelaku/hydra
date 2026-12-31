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
    guidance = (
        "For each discovered query parameter, propose a proof that puts a classic "
        "injection probe in its value (for example a single quote) and sets "
        "'expect_contains' to a substring of a database or syntax error message "
        "(for example 'SQL syntax' or 'error'). Do not set 'expect_status': a "
        "vulnerable app often returns the leaked error with a normal 200, so pinning "
        "a 4xx/5xx status would wrongly reject the proof — rely on 'expect_contains' "
        "alone. The flaw is that the probe is not rejected, so never expect the "
        "application to sanitize it."
    )
    prompt_version = "v3"
