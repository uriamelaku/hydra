"""Deterministic check for missing HTTP security headers.

Whether a standard hardening header is present is a yes/no fact already
answered by the fingerprinting request recon made — asking a model to judge
it would be paying for a lookup table. Same idea as `source_secrets` and
`apk_exposure`: a recognized, well-defined check belongs in deterministic
logic, not an LLM call.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from hydra.attackers.base import Attacker
from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Severity, Target
from hydra.llm.client import LLMClient
from hydra.recon.result import ReconResult

_HEAD_NAME = "security_headers"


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
        """Compare the fingerprint's headers against the expected baseline."""

        await bus.emit("head.started", f"[{self.name}] checking security headers", head=self.name)

        findings = [
            _to_finding(expected)
            for expected in _EXPECTED_HEADERS
            if expected.name not in recon.fingerprint.headers
        ]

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
