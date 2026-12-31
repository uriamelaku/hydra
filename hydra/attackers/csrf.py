"""The CSRF head — state-changing requests with no anti-CSRF protection.

CSRF works only because a browser attaches cookies by itself. Another site cannot
make a victim's browser add a bearer token or a custom header, so a request that
needs one is not forgeable and is never reported here.
"""

from __future__ import annotations

import re

import httpx

from hydra.attackers.base import LLMAttacker
from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Target
from hydra.llm.client import LLMClient
from hydra.recon.api_schema import ApiEndpoint
from hydra.recon.result import ReconResult

# The only headers a forged cross-site request can carry without the target's consent.
_FORGEABLE_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "content-language",
        "content-type",
        "cookie",
        "origin",
        "referer",
        "user-agent",
    }
)

# Names of documented headers that carry a login credential, such as X-API-Key.
_CREDENTIAL_HEADER = re.compile(r"auth|token|api[-_]?key", re.IGNORECASE)

# An anti-CSRF header is a defense, not a credential: accepting a request without
# it is exactly the flaw this head looks for.
_ANTI_CSRF_HEADER = re.compile(r"csrf|xsrf", re.IGNORECASE)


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
        "Focus on state-changing endpoints (POST, PUT, PATCH). Only cookie-based "
        "login can be forged: skip every endpoint authenticated by a bearer token, an "
        "Authorization header or any custom header, and never put such a header in a "
        "proof. Propose a proof that "
        "sends the request with no anti-CSRF token and expects it to be ACCEPTED "
        "(expect_status 200), since accepting a forged, token-less request is the "
        "flaw. These responses are not sampled above, so rely on the status; only "
        "add 'expect_contains' if you are sure of the exact text the endpoint returns."
    )
    prompt_version = "v3"

    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Return the model's proposals, minus requests another site cannot forge."""

        kept: list[Finding] = []
        for finding in await super().run(target, recon, bus, llm, client):
            if _is_forgeable(finding, recon.endpoints):
                kept.append(finding)
                continue
            await bus.emit(
                "head.finding_dropped",
                f"[{self.name}] not forgeable, needs a non-cookie credential: {finding.title}",
                head=self.name,
                finding_id=finding.id,
            )
        return kept


def _is_forgeable(finding: Finding, endpoints: list[ApiEndpoint]) -> bool:
    """True unless the request needs a header that another site cannot send."""

    check = finding.check
    if not isinstance(check, ProofCheck):
        return True  # Nothing to judge here; the verifier drops it for lacking a proof.
    if any(name.strip().lower() not in _FORGEABLE_HEADERS for name in check.headers or {}):
        return False
    return not any(
        _needs_credential_header(endpoint)
        for endpoint in endpoints
        if _is_request_to(endpoint, check)
    )


def _needs_credential_header(endpoint: ApiEndpoint) -> bool:
    """True if the target documents a login credential sent as a header."""

    return any(
        item.location == "header"
        and _CREDENTIAL_HEADER.search(item.name) is not None
        and _ANTI_CSRF_HEADER.search(item.name) is None
        for item in endpoint.inputs
    )


def _is_request_to(endpoint: ApiEndpoint, check: ProofCheck) -> bool:
    """True if the proof calls this endpoint, whose path may be a template."""

    literal_parts = re.split(r"\{[^}]+\}", endpoint.path)
    pattern = "[^/]+".join(re.escape(part) for part in literal_parts)
    path = check.path.split("?", 1)[0]
    return endpoint.method == check.method and re.fullmatch(pattern, path) is not None
