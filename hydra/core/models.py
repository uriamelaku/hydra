"""Shared data models that move between layers.

These are deliberately small, explicit dataclasses. Every layer speaks in terms
of these types rather than passing loose dicts around.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """How serious a finding is. Ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Severities from most to least serious. A plain StrEnum has no intrinsic
# order, so anything that needs to rank by severity (the report's summary,
# the chainer's ranking) shares this one list instead of each defining its own.
SEVERITY_ORDER: list[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def severity_rank(severity: Severity) -> int:
    """Return how serious `severity` is, higher meaning more serious.

    Useful as a sort key (descending) or to add up a chain's severities.
    """

    return len(SEVERITY_ORDER) - SEVERITY_ORDER.index(severity)


class TargetKind(StrEnum):
    """The kind of system under test. Each kind has its own target adapter."""

    WEB = "web"
    APK = "apk"
    SOURCE = "source"


@dataclass(frozen=True, slots=True)
class Target:
    """A system Hydra has been pointed at.

    `location` is a base URL for WEB targets, or a filesystem path for APK and
    SOURCE targets.
    """

    kind: TargetKind
    location: str


@dataclass(frozen=True, slots=True)
class ProofCheck:
    """A machine-checkable proof: one HTTP request and what to expect back.

    The verifier re-runs this against the target. A finding without a check
    cannot be reproduced and is dropped. `headers` and `json_body` are optional
    and let a check carry auth headers or a request body when the flaw only
    reproduces that way (e.g. a CSRF POST, an authenticated request).
    """

    method: str
    path: str
    expect_status: int | None = None
    expect_contains: str | None = None
    #: A response header name (lowercase) that must still be absent for the
    #: finding to still hold, e.g. a missing security header.
    expect_header_missing: str | None = None
    headers: dict[str, str] | None = None
    json_body: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class FileCheck:
    """A reproducible proof for a source-directory finding.

    The verifier re-reads the file and confirms the pattern still matches, so
    a finding only ships if the secret is genuinely still present.
    """

    file_path: str
    pattern: str


@dataclass(frozen=True, slots=True)
class ApkCheck:
    """A reproducible proof for an APK-target finding.

    The verifier re-parses the APK's manifest and permissions and confirms
    the named condition (e.g. "debuggable", "exported:activity:.MainActivity")
    still holds, via `hydra.attackers.apk_exposure.condition_holds`.
    """

    apk_path: str
    condition_id: str


#: Every kind of proof a Finding can carry. New target kinds add a new member
#: here and a matching branch in the verifier, nothing else.
Check = ProofCheck | FileCheck | ApkCheck


@dataclass(slots=True)
class Finding:
    """A single discovered issue.

    A finding is only trustworthy once `verified` is True: the verifier must be
    able to re-run its `check` and reproduce the result, otherwise it is dropped.
    `proof` is the human-readable version of the same step.
    """

    id: str
    title: str
    severity: Severity
    head: str
    evidence: str
    proof: str
    recommendation: str = ""
    standard: str = ""
    check: Check | None = None
    verified: bool = False


@dataclass(slots=True)
class Chain:
    """An ordered set of findings that compose into one larger attack."""

    narrative: str
    findings: list[Finding] = field(default_factory=list)


def new_timestamp() -> float:
    """Return the current wall-clock time, used to stamp events and findings."""

    return time.time()
