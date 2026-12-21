"""The data-exposure head — sensitive data left reachable."""

from __future__ import annotations

from hydra.attackers.base import LLMAttacker


class DataExposureAttacker(LLMAttacker):
    """Head specialized in sensitive data exposure."""

    name = "data_exposure"
    system = (
        "You are a careful web application security tester. You focus only on "
        "sensitive data exposure: readable config files, verbose errors, personal "
        "data in responses. You propose issues to test, each with concrete "
        "evidence and a reproducible proof. You never invent results."
    )
    task = "Propose sensitive data exposure issues to test."
