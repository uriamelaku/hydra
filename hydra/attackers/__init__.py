"""The attack heads. Each class here probes one class of weakness.

To add a new head: create a module, subclass LLMAttacker with a name, system
prompt and task, and list it in `default_heads()`. Nothing else changes.
"""

from hydra.attackers.auth import AuthAttacker
from hydra.attackers.base import Attacker, LLMAttacker
from hydra.attackers.business_logic import BusinessLogicAttacker
from hydra.attackers.csrf import CSRFAttacker
from hydra.attackers.data_exposure import DataExposureAttacker
from hydra.attackers.injection import InjectionAttacker
from hydra.attackers.misconfig import MisconfigAttacker
from hydra.attackers.secrets import SecretsAttacker
from hydra.attackers.security_headers import SecurityHeadersAttacker

__all__ = [
    "Attacker",
    "LLMAttacker",
    "AuthAttacker",
    "InjectionAttacker",
    "DataExposureAttacker",
    "SecretsAttacker",
    "BusinessLogicAttacker",
    "CSRFAttacker",
    "SecurityHeadersAttacker",
    "MisconfigAttacker",
    "default_heads",
]


def default_heads() -> list[Attacker]:
    """Return the heads Hydra runs by default."""

    return [
        AuthAttacker(),
        InjectionAttacker(),
        DataExposureAttacker(),
        SecretsAttacker(),
        BusinessLogicAttacker(),
        CSRFAttacker(),
        SecurityHeadersAttacker(),
        MisconfigAttacker(),
    ]
