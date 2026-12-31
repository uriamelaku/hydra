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
    guidance = (
        "Focus on state-changing endpoints (POST, PUT, PATCH). Propose a proof that "
        "supplies an abusive value in the query string — such as a negative or "
        "absurd amount — and expects the request to be ACCEPTED (expect_status 200), "
        "because the flaw is the missing validation. These responses are not sampled "
        "above, so rely on the status; only add 'expect_contains' if you are sure of "
        "the exact text the endpoint returns."
    )
    prompt_version = "v2"
