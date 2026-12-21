"""The bundled result of recon, passed from recon to the attack heads."""

from __future__ import annotations

from dataclasses import dataclass, field

from hydra.recon.fingerprint import Fingerprint


@dataclass(slots=True)
class ReconResult:
    """Everything recon learned about the target.

    Heads read this to decide whether they apply and where to aim.
    """

    fingerprint: Fingerprint
    paths: list[str] = field(default_factory=list)
