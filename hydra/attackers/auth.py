"""The authentication & access-control head."""

from __future__ import annotations

from hydra.attackers.base import LLMAttacker


class AuthAttacker(LLMAttacker):
    """Head specialized in authentication and broken access control."""

    name = "auth"
    system = (
        "You are a careful web application security tester. You focus only on "
        "authentication and broken access control. You propose issues to test, "
        "each with concrete evidence and a reproducible proof. You never invent "
        "results."
    )
    task = "Propose authentication and broken access control issues to test."
