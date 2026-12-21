"""Shared data models that move between layers.

These are deliberately small, explicit dataclasses. Every layer speaks in terms
of these types rather than passing loose dicts around.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    """How serious a finding is. Ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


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


@dataclass(slots=True)
class Finding:
    """A single discovered issue.

    A finding is only trustworthy once `verified` is True: the verifier must be
    able to re-run `proof` and reproduce the result, otherwise it is dropped.
    """

    id: str
    title: str
    severity: Severity
    head: str
    evidence: str
    proof: str
    recommendation: str = ""
    standard: str = ""
    verified: bool = False


@dataclass(slots=True)
class Chain:
    """An ordered set of findings that compose into one larger attack."""

    narrative: str
    findings: list[Finding] = field(default_factory=list)


def new_timestamp() -> float:
    """Return the current wall-clock time, used to stamp events and findings."""

    return time.time()
