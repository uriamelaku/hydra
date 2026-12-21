"""The attack heads. Each class here probes one class of weakness.

To add a new head: create a module, subclass Attacker, and list it in
`default_heads()`. Nothing else in the system needs to change.
"""

from hydra.attackers.auth import AuthAttacker
from hydra.attackers.base import Attacker

__all__ = ["Attacker", "AuthAttacker", "default_heads"]


def default_heads() -> list[Attacker]:
    """Return the heads Hydra runs by default."""

    return [AuthAttacker()]
