"""Deterministic checks for common server misconfigurations.

Whether a server leaks its `.git` directory, serves a directory listing, exposes
a metrics or API-description endpoint, or still answers the HTTP TRACE method is
a yes/no fact about the live target, not a judgement call — so, like
`security_headers`, this head settles it with plain requests instead of paying
for a model call. Each finding carries an HTTP proof the verifier can re-run.

Two rules keep it honest and safe:

* **A nonexistent-path control.** Before trusting any "this path exists" signal,
  the head asks for a path that cannot exist. A target that answers `200` to
  everything would otherwise light up every check; requiring a content marker
  that the control response does *not* contain means an always-`200` site is
  left alone.
* **No side effects.** Only GET (and the side-effect-free TRACE) are ever sent.
  No state-changing method is used to probe, so a scan can never alter the
  target.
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

_HEAD_NAME = "misconfig"

# A path chosen so no real resource can live there. Its response is the baseline
# a real finding has to beat: a marker that also appears here proves nothing.
_CONTROL_PATH = "/hydra-nonexistent-control-9f3c1a"

# How many probes to run at once, bounding the load the head puts on the target.
_MAX_CONCURRENT_REQUESTS = 6


@dataclass(frozen=True, slots=True)
class _SensitiveResource:
    """One path this head probes, and the literal body markers that prove it.

    A resource is flagged only when the response is `200` and one of `markers`
    appears in its body but not in the control body. The matched marker becomes
    the finding's `expect_contains`, so the verifier re-checks the exact text
    that identified it — never a value that merely happened to be there.
    """

    path: str
    markers: tuple[str, ...]
    severity: Severity
    title: str
    recommendation: str


# Marker strings are matched case-sensitively, exactly as the verifier re-checks
# them. Each marker is text that genuinely belongs to the exposed resource, so
# it both identifies the leak and survives re-verification.
_SENSITIVE_RESOURCES: tuple[_SensitiveResource, ...] = (
    _SensitiveResource(
        "/.git/config",
        ("[core]",),
        Severity.HIGH,
        "Exposed Git configuration at /.git/config",
        "Stop serving the .git directory; block dotfiles at the web server or move the repo "
        "outside the web root.",
    ),
    _SensitiveResource(
        "/.git/HEAD",
        ("ref: refs/",),
        Severity.HIGH,
        "Exposed Git repository at /.git/HEAD",
        "Stop serving the .git directory so the repository history cannot be reconstructed.",
    ),
    _SensitiveResource(
        "/.env",
        ("SECRET", "PASSWORD", "API_KEY", "APIKEY", "TOKEN", "AWS_", "DATABASE_URL", "PRIVATE_KEY"),
        Severity.HIGH,
        "Exposed environment file at /.env",
        "Never place .env inside the web root; block dotfiles at the web server.",
    ),
    _SensitiveResource(
        "/openapi.json",
        ("openapi",),
        Severity.MEDIUM,
        "Exposed API description at /openapi.json",
        "Require authentication for the API schema, or do not serve it in production.",
    ),
    _SensitiveResource(
        "/swagger.json",
        ("swagger", "openapi"),
        Severity.MEDIUM,
        "Exposed API description at /swagger.json",
        "Require authentication for the API schema, or do not serve it in production.",
    ),
    _SensitiveResource(
        "/v2/api-docs",
        ("swagger", "openapi"),
        Severity.MEDIUM,
        "Exposed API description at /v2/api-docs",
        "Require authentication for the API schema, or do not serve it in production.",
    ),
    _SensitiveResource(
        "/metrics",
        ("# HELP", "# TYPE"),
        Severity.MEDIUM,
        "Exposed Prometheus metrics at /metrics",
        "Restrict /metrics to the monitoring network; it leaks internal counters and paths.",
    ),
    _SensitiveResource(
        "/server-status",
        ("Apache Server Status",),
        Severity.MEDIUM,
        "Exposed Apache server-status page",
        "Limit mod_status to localhost; it exposes live requests and client addresses.",
    ),
    # Directory listings: both nginx/Apache autoindex and Python's http.server.
    _SensitiveResource(
        "/static/",
        ("Index of", "Directory listing for"),
        Severity.MEDIUM,
        "Directory listing enabled at /static/",
        "Disable automatic directory indexing so the file tree is not browsable.",
    ),
    _SensitiveResource(
        "/uploads/",
        ("Index of", "Directory listing for"),
        Severity.MEDIUM,
        "Directory listing enabled at /uploads/",
        "Disable automatic directory indexing so uploaded files are not browsable.",
    ),
    _SensitiveResource(
        "/files/",
        ("Index of", "Directory listing for"),
        Severity.MEDIUM,
        "Directory listing enabled at /files/",
        "Disable automatic directory indexing so the file tree is not browsable.",
    ),
)


@dataclass(frozen=True, slots=True)
class _Control:
    """The nonexistent-path baseline a real finding has to be distinguishable from."""

    status: int | None
    body: str


class MisconfigAttacker(Attacker):
    """Flags exposed sensitive paths, directory listings and the TRACE method."""

    name = _HEAD_NAME

    def applies_to(self, recon: ReconResult) -> bool:
        """Apply whenever the target responded to the initial fingerprint."""

        return recon.fingerprint.reachable

    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Probe for misconfigurations and return one finding per confirmed issue."""

        await bus.emit(
            "head.started", f"[{self.name}] probing for misconfigurations", head=self.name
        )

        control = await self._fetch_control(target, client)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_REQUESTS)
        probed = await asyncio.gather(
            *(
                self._probe_resource(target, resource, control, client, semaphore)
                for resource in _SENSITIVE_RESOURCES
            )
        )
        findings = [finding for finding in probed if finding is not None]

        trace_finding = await self._probe_trace(target, client)
        if trace_finding is not None:
            findings.append(trace_finding)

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

    async def _fetch_control(self, target: Target, client: httpx.AsyncClient) -> _Control:
        """Ask for a path that cannot exist, to learn how the target answers the absent."""

        try:
            response = await client.get(target.location.rstrip("/") + _CONTROL_PATH)
        except (httpx.HTTPError, httpx.InvalidURL, ScopeError):
            return _Control(status=None, body="")
        return _Control(status=response.status_code, body=response.text)

    async def _probe_resource(
        self,
        target: Target,
        resource: _SensitiveResource,
        control: _Control,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
    ) -> Finding | None:
        """GET one sensitive path; return a finding only if a marker truly distinguishes it."""

        async with semaphore:
            try:
                response = await client.get(target.location.rstrip("/") + resource.path)
            except (httpx.HTTPError, httpx.InvalidURL, ScopeError):
                return None
        if response.status_code != httpx.codes.OK:
            return None
        marker = _discriminating_marker(resource.markers, response.text, control.body)
        if marker is None:
            return None
        return _resource_finding(resource, marker)

    async def _probe_trace(self, target: Target, client: httpx.AsyncClient) -> Finding | None:
        """Send one TRACE request; flag the method only if the server actually answers it."""

        try:
            response = await client.request("TRACE", target.location.rstrip("/") + "/")
        except (httpx.HTTPError, httpx.InvalidURL, ScopeError):
            return None
        if response.status_code != httpx.codes.OK:
            return None
        return Finding(
            id=f"{_HEAD_NAME}-http-trace",
            title="HTTP TRACE method enabled",
            severity=Severity.LOW,
            head=_HEAD_NAME,
            evidence="TRACE / returned 200, so the server echoes requests (Cross-Site Tracing).",
            proof="Re-send TRACE / and confirm it is still answered with 200.",
            recommendation="Disable the TRACE method at the web server.",
            standard="OWASP Testing Guide (OTG-CONFIG-006)",
            check=ProofCheck(method="TRACE", path="/", expect_status=httpx.codes.OK),
            verified=False,
        )


def _discriminating_marker(markers: tuple[str, ...], body: str, control_body: str) -> str | None:
    """Return the first marker present in `body` but absent from the control, else None.

    Requiring absence from the control body is what stops an always-`200` target
    from being flagged: a marker that also shows up on a path that cannot exist
    is not evidence of anything.
    """

    for marker in markers:
        if marker in body and marker not in control_body:
            return marker
    return None


def _resource_finding(resource: _SensitiveResource, marker: str) -> Finding:
    """Build a finding whose proof re-requests the path and re-checks the matched marker."""

    return Finding(
        id=f"{_HEAD_NAME}{resource.path.replace('/', '-').rstrip('-')}",
        title=resource.title,
        severity=resource.severity,
        head=_HEAD_NAME,
        evidence=f"GET {resource.path} returned 200 with {marker!r} in the body.",
        proof=f"Re-request GET {resource.path} and confirm {marker!r} is still returned with 200.",
        recommendation=resource.recommendation,
        standard="OWASP Testing Guide (Configuration Management)",
        check=ProofCheck(
            method="GET",
            path=resource.path,
            expect_status=httpx.codes.OK,
            expect_contains=marker,
        ),
        verified=False,
    )
