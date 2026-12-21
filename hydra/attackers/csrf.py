"""The CSRF head — state-changing requests with no anti-CSRF protection."""

from __future__ import annotations

from hydra.attackers.base import LLMAttacker


class CSRFAttacker(LLMAttacker):
    """Head specialized in Cross-Site Request Forgery."""

    name = "csrf"
    system = (
        "You are a careful web application security tester. You focus only on "
        "CSRF: state-changing requests accepted with no anti-CSRF token and no "
        "SameSite cookie protection. You propose issues to test, each with "
        "concrete evidence and a reproducible proof. You never invent results."
    )
    task = "Propose csrf issues to test."
