"""The base classes every attack head inherits.

`Attacker` is the minimal interface. `LLMAttacker` implements the common shape:
ask the model, given recon, for structured findings with machine-checkable
proofs, and emit events along the way. A concrete head only supplies its name,
its system prompt and its one-line task — the mechanics live here, so the heads
stay small and consistent.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import httpx

from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Severity, Target
from hydra.llm.client import LLMClient
from hydra.llm.prompts import PROMPT_REGISTRY, PromptTemplate
from hydra.llm.structured_call import complete_structured
from hydra.recon.openapi import Endpoint
from hydra.recon.result import ReconResult
from hydra.recon.sample import ResponseSample

# A real JSON Schema (Draft 2020-12), not just a shape hint: it is both sent
# to the model as the format to follow and used locally, via `validate`, to
# check what came back. `to_finding` below still coerces each field
# defensively — a head's findings should survive one bad item — but schema
# validation gives us a real signal, emitted on the bus, when the model drifts
# from the contract instead of silently discarding what it got wrong.
_CHECK_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "method": {"type": "string"},
        "path": {"type": "string"},
        "expect_status": {"type": "integer"},
        "expect_contains": {"type": "string"},
        "expect_header_missing": {"type": "string"},
        "headers": {"type": "object"},
        "json_body": {"type": "object"},
    },
    "required": ["method", "path"],
}

_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "severity": {"enum": ["info", "low", "medium", "high", "critical"]},
        "evidence": {"type": "string"},
        "proof": {"type": "string"},
        "recommendation": {"type": "string"},
        "standard": {"type": "string"},
        "check": _CHECK_SCHEMA,
    },
    "required": ["title", "severity", "evidence", "proof"],
}

# The JSON shape every head asks the model to return.
SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"findings": {"type": "array", "items": _FINDING_SCHEMA}},
    "required": ["findings"],
}


class Attacker(ABC):
    """One head of the Hydra: a specialized attack module."""

    #: Short, stable name used in events and on findings (e.g. "auth").
    name: str = "attacker"

    @abstractmethod
    def applies_to(self, recon: ReconResult) -> bool:
        """Return True if this head is worth running against the target."""

    @abstractmethod
    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Probe the target and return the findings this head produced."""


class LLMAttacker(Attacker):
    """A head that asks the model for findings. Subclasses set the prompt."""

    #: The system prompt that frames this head's specialty.
    system: str = ""
    #: One line telling the model what to look for, appended to the prompt.
    task: str = "Propose issues to test."
    #: Optional head-specific guidance on how to shape a proof, appended after
    #: the task. Used where a flaw cannot be seen in a GET sample — a POST that
    #: must be sent, or an injection payload — so the head still proves the
    #: insecure outcome instead of guessing a response string.
    guidance: str = ""
    #: Bump this when `system` or `task` is tuned, to keep the old wording
    #: addressable in PROMPT_REGISTRY instead of silently overwriting it.
    prompt_version: str = "v1"

    def __init__(self) -> None:
        PROMPT_REGISTRY.register(
            self.name,
            PromptTemplate(system=self.system, user=self.task, version=self.prompt_version),
        )

    def applies_to(self, recon: ReconResult) -> bool:
        """By default, apply whenever the target was reachable."""

        return recon.fingerprint.reachable

    def build_prompt(self, target: Target, recon: ReconResult) -> str:
        """Build the user prompt from recon results."""

        paths = ", ".join(recon.paths) or "none discovered"
        params = ", ".join(recon.query_params) or "none discovered"
        forms = (
            "; ".join(
                f"{form.method} {form.action} [{', '.join(form.field_names)}]"
                for form in recon.forms
            )
            or "none discovered"
        )
        endpoints = (
            "; ".join(_format_endpoint(endpoint) for endpoint in recon.endpoints)
            or "none discovered"
        )
        samples = "\n".join(_format_sample(sample) for sample in recon.samples) or "none sampled"
        return (
            f"Target: {target.location}\n"
            f"Discovered endpoints (method path [params]): {endpoints}\n"
            f"Discovered paths: {paths}\n"
            f"Discovered query parameters: {params}\n"
            f"Discovered forms: {forms}\n"
            f"Sampled responses (what the target actually returned to a GET):\n"
            f"{samples}\n"
            f"Only propose issues against endpoints and paths listed above; do not invent "
            f"routes that were not discovered. Base each proof on the sampled responses: set "
            f"'expect_contains' to text that really appears above, and do not assume inputs are "
            f"validated — if a sample shows a weakness (a secret in a body, another user's data, "
            f"a raw error), prove exactly that. Text shown as '<redacted>' is masked and is NOT "
            f"in the real response: never put '<redacted>' in a proof — match instead on nearby "
            f"unmasked text, such as a field name (SECRET_KEY) or a known prefix (sk_live_).\n"
            f"{self.task}"
            f"{chr(10) + self.guidance if self.guidance else ''}"
        )

    async def run(
        self,
        target: Target,
        recon: ReconResult,
        bus: EventBus,
        llm: LLMClient,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Ask the model for findings and return them unverified."""

        await bus.emit("head.started", f"[{self.name}] {self.task}", head=self.name)

        response = await complete_structured(
            llm,
            system=self.system,
            user=self.build_prompt(target, recon),
            schema=SCHEMA,
            bus=bus,
            warning_kind="head.schema_warning",
            head=self.name,
        )
        findings = [
            to_finding(self.name, item, index)
            for index, item in enumerate(_findings_list(response), start=1)
            if isinstance(item, dict)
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
            f"[{self.name}] proposed {len(findings)} finding(s)",
            head=self.name,
            count=len(findings),
        )
        return findings


def _format_endpoint(endpoint: Endpoint) -> str:
    """Render one endpoint as 'METHOD /path [name:in, ...]' for a prompt line."""

    params = ", ".join(f"{param.name}:{param.location}" for param in endpoint.params)
    return f"{endpoint.method} {endpoint.path} [{params}]"


def _format_sample(sample: ResponseSample) -> str:
    """Render one sampled response as a single compact prompt line."""

    snippet = " ".join(sample.snippet.split())
    return f"- {sample.method} {sample.path} -> {sample.status}: {snippet}"


def _findings_list(response: dict[str, Any]) -> list[Any]:
    """Return response["findings"] as a list, tolerating a missing or null key.

    A real model sometimes answers `{"findings": null}` instead of omitting the
    key or using `[]`. `.get(key, default)` only applies the default when the
    key is absent, so this guards the case the model returns the key explicitly
    set to something that isn't a list, failing loudly via an empty result
    rather than raising inside the orchestrator's gather.
    """

    value = response.get("findings")
    return value if isinstance(value, list) else []


def to_finding(head: str, item: dict[str, Any], index: int) -> Finding:
    """Convert one raw model item into an unverified Finding."""

    return Finding(
        id=f"{head}-{index}",
        title=str(item.get("title", "untitled")),
        severity=_severity(item.get("severity")),
        head=head,
        evidence=str(item.get("evidence", "")),
        proof=str(item.get("proof", "")),
        recommendation=str(item.get("recommendation", "")),
        standard=str(item.get("standard", "")),
        check=_parse_check(item.get("check")),
        verified=False,
    )


def _severity(value: Any) -> Severity:
    """Parse a severity string, defaulting to MEDIUM when unknown."""

    try:
        return Severity(str(value).lower())
    except ValueError:
        return Severity.MEDIUM


def _parse_check(raw: Any) -> ProofCheck | None:
    """Build a ProofCheck from a raw model item, or None if absent or invalid."""

    if not isinstance(raw, dict) or "path" not in raw:
        return None
    return ProofCheck(
        method=str(raw.get("method", "GET")).upper(),
        path=str(raw["path"]),
        expect_status=_as_int(raw.get("expect_status")),
        expect_contains=_as_str_or_none(raw.get("expect_contains")),
        expect_header_missing=_as_str_or_none(raw.get("expect_header_missing")),
        headers=_as_str_dict_or_none(raw.get("headers")),
        json_body=raw.get("json_body") if isinstance(raw.get("json_body"), dict) else None,
    )


def _as_int(value: Any) -> int | None:
    """Coerce a value to int, or None when it is missing or not a number."""

    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str_or_none(value: Any) -> str | None:
    """Return a non-empty string or None."""

    text = str(value) if value is not None else ""
    return text or None


def _as_str_dict_or_none(value: Any) -> dict[str, str] | None:
    """Return a dict with string keys and values, or None when invalid/absent."""

    if not isinstance(value, dict) or not value:
        return None
    return {str(key): str(val) for key, val in value.items()}
