"""The business-logic head — flaws in the rules, not the plumbing."""

from __future__ import annotations

from hydra.attackers.base import LLMAttacker


class BusinessLogicAttacker(LLMAttacker):
    """Head specialized in business logic flaws."""

    name = "business_logic"
    system = (
        "You are a careful web application security tester. You focus only on "
        "business logic flaws: negative amounts, skipped steps, abusing valid "
        "operations. You propose issues to test, each with concrete evidence and a "
        "reproducible proof. You never invent results."
    )
    task = "Propose business logic flaw issues to test."
