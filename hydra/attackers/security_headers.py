"""Deterministic check for missing HTTP security headers.

Whether a standard hardening header is present is a yes/no fact already
answered by the fingerprinting request recon made — asking a model to judge
it would be paying for a lookup table. Same idea as `source_secrets` and
`apk_exposure`: a recognized, well-defined check belongs in deterministic
logic, not an LLM call.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import httpx

from hydra.attackers.base import Attacker
from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Severity, Target
from hydra.core.scope import ScopeError
from hydra.llm.client import LLMClient
from hydra.recon.result import ReconResult

_HEAD_NAME = "security_headers"

# How many non-root paths to re-check for header consistency, and how many at
# once. A header the root sends but a sub-path drops is a real hole the
# root-only check would miss, but checking every discovered path would be noise
# and load for no extra signal — the first few are enough to catch it.
_MAX_EXTRA_PATHS = 5
_MAX_CONCURRENT_REQUESTS = 5


@dataclass(frozen=True, slots=True)
class _ExpectedHeader:
    """One header this head expects an app to send."""

    name: str
    severity: Severity
    standard: str
    recommendation: str


# OWASP's Secure Headers Project baseline. Severity reflects what an
# attacker actually gains from the absence, not just "a rule was broken".
_EXPECTED_HEADERS: tuple[_ExpectedHeader, ...] = (
    _ExpectedHeader(
        "content-security-policy",
        Severity.MEDIUM,
        "OWASP Secure Headers Project",
        "Set a Content-Security-Policy that restricts script and style sources.",
    ),
    _ExpectedHeader(
        "strict-transport-security",
        Severity.MEDIUM,
        "OWASP Secure Headers Project",
        "Set Strict-Transport-Security so the browser never falls back to plain HTTP.",
    ),
    _ExpectedHeader(
        "x-frame-options",
        Severity.MEDIUM,
        "OWASP Secure Headers Project",
        "Set X-Frame-Options: DENY (or an equivalent CSP frame-ancestors) to stop clickjacking.",
    ),
    _ExpectedHeader(
        "x-content-type-options",
        Severity.LOW,
        "OWASP Secure Headers Project",
        "Set X-Content-Type-Options: nosniff to stop MIME-sniffing away from the declared type.",
    ),
    _ExpectedHeader(
        "referrer-policy",
        Severity.INFO,
        "OWASP Secure Headers Project",
        "Set a Referrer-Policy (e.g. strict-origin-when-cross-origin) to limit what leaks "
        "to third-party links.",
    ),
    _ExpectedHeader(
        "permissions-policy",
        Severity.INFO,
        "OWASP Secure Headers Project",
        "Set a Permissions-Policy to disable browser features the app does not use.",
    ),
)


class SecurityHeadersAttacker(Attacker):
    """Flags standard hardening headers the target's response never sent."""

    name = _HEAD_NAME

    def applies_to(self, recon: ReconResult) -> bool:
        return recon.fingerprint.reachable

    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Compare the fingerprint's headers against the expected baseline.

        The root response is judged against the full baseline. Every header the
        root *does* send is then re-checked on a few other discovered paths, so
        a header that is present at `/` but dropped on, say, `/api` — a hole the
        root-only check would never see — is caught too.
        """

        await bus.emit("head.started", f"[{self.name}] checking security headers", head=self.name)

        root_headers = recon.fingerprint.headers
        findings = [
            _to_finding(expected)
            for expected in _EXPECTED_HEADERS
            if expected.name not in root_headers
        ]
        findings.extend(await self._check_extra_paths(target, recon, root_headers, client))

        for finding in findings:
            await bus.emit(
                "head.finding",
                f"[{self.name}] {finding.severity}: {finding.title}",
                head=self.name,
                finding_id=finding.id,
                severity=finding.severity,
            )

        await bus.emit(
            "head.done",
            f"[{self.name}] found {len(findings)} finding(s)",
            head=self.name,
            count=len(findings),
        )
        return findings

    async def _check_extra_paths(
        self,
        target: Target,
        recon: ReconResult,
        root_headers: dict[str, str],
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Re-check headers the root sent on a few other paths; flag any that drop one.

        Only headers present on the root are worth re-checking: a header missing
        everywhere is already reported once against the root, so repeating it per
        path would add noise, not signal. A header present at the root but gone
        on a sub-path is the inconsistency this catches.
        """

        present = tuple(header for header in _EXPECTED_HEADERS if header.name in root_headers)
        paths = [path for path in recon.paths if path not in ("/", "")][:_MAX_EXTRA_PATHS]
        if not present or not paths:
            return []

        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_REQUESTS)
        per_path = await asyncio.gather(
            *(self._check_one_path(target, path, present, client, semaphore) for path in paths)
        )
        return [finding for findings in per_path for finding in findings]

    async def _check_one_path(
        self,
        target: Target,
        path: str,
        present: tuple[_ExpectedHeader, ...],
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
    ) -> list[Finding]:
        """GET one path and report any root-present header that is absent from it."""

        async with semaphore:
            try:
                response = await client.get(target.location.rstrip("/") + path)
            except (httpx.HTTPError, httpx.InvalidURL, ScopeError):
                return []
        return [
            _to_path_finding(expected, path)
            for expected in present
            if expected.name not in response.headers
        ]


def _to_path_finding(expected: _ExpectedHeader, path: str) -> Finding:
    """Build a Finding for a header the root sent but this path dropped."""

    return Finding(
        id=f"{_HEAD_NAME}-{expected.name}-at-{path.strip('/').replace('/', '-') or 'root'}",
        title=f"Missing {expected.name} header on {path}",
        severity=expected.severity,
        head=_HEAD_NAME,
        evidence=(
            f"GET {path} did not include a {expected.name} header, though the root response did."
        ),
        proof=f"Re-request GET {path} and confirm the {expected.name} header is still absent.",
        recommendation=expected.recommendation,
        standard=expected.standard,
        check=ProofCheck(method="GET", path=path, expect_header_missing=expected.name),
    )


def _to_finding(expected: _ExpectedHeader) -> Finding:
    """Build a Finding whose proof is re-requesting '/' and checking for the header."""

    return Finding(
        id=f"{_HEAD_NAME}-{expected.name}",
        title=f"Missing {expected.name} header",
        severity=expected.severity,
        head=_HEAD_NAME,
        evidence=f"GET / did not include a {expected.name} header in the response.",
        proof=f"Re-request GET / and confirm the {expected.name} header is still absent.",
        recommendation=expected.recommendation,
        standard=expected.standard,
        check=ProofCheck(method="GET", path="/", expect_header_missing=expected.name),
    )
