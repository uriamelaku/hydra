"""The bundled result of recon, passed from recon to the attack heads."""

from __future__ import annotations

from dataclasses import dataclass, field

from hydra.recon.crawl import FormInfo
from hydra.recon.fingerprint import Fingerprint


@dataclass(slots=True)
class ReconResult:
    """Everything recon learned about the target.

    Heads read this to decide whether they apply and where to aim. `paths`
    comes from crawling the target's own links, not a fixed guess list.
    """

    fingerprint: Fingerprint
    paths: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
