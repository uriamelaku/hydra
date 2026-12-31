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
    guidance = (
        "Focus on state-changing endpoints (POST, PUT, PATCH). Propose a proof that "
        "sends the request with no anti-CSRF token and expects it to be ACCEPTED "
        "(expect_status 200), since accepting a forged, token-less request is the "
        "flaw. These responses are not sampled above, so rely on the status; only "
        "add 'expect_contains' if you are sure of the exact text the endpoint returns."
    )
    prompt_version = "v2"
