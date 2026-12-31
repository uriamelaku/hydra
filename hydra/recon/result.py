"""The bundled result of recon, passed from recon to the attack heads."""

from __future__ import annotations

from dataclasses import dataclass, field

from hydra.recon.api_schema import ApiEndpoint
from hydra.recon.crawl import FormInfo
from hydra.recon.fingerprint import Fingerprint
from hydra.recon.sample import ResponseSample


@dataclass(slots=True)
class ReconResult:
    """Everything recon learned about the target.

    Heads read this to decide whether they apply and where to aim. `paths`
    comes from crawling the target's own links, not a fixed guess list;
    `endpoints` comes from the target's own API description when it has one, and
    is the most precise map of the surface a head can aim at; `samples` are
    short, secret-masked snippets of what GET endpoints actually returned, so a
    head can match a proof against real response text instead of guessing.
    """

    fingerprint: Fingerprint
    paths: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    endpoints: list[ApiEndpoint] = field(default_factory=list)
    samples: list[ResponseSample] = field(default_factory=list)
