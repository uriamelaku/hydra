"""Deterministic secret scanning for a source-directory target.

Unlike the web heads, this never calls the model. Hardcoded-secret patterns
are a solved, well-known problem — matching them is exactly the kind of thing
that belongs in deterministic logic rather than an LLM call. This is the same
idea the whole project is built around: turn a recognized pattern into
deterministic logic instead of paying for a model call every time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from hydra.core.events import EventBus
from hydra.core.models import FileCheck, Finding, Severity
from hydra.recon.source import SourceReconResult

_HEAD_NAME = "source_secrets"


@dataclass(frozen=True, slots=True)
class _SecretPattern:
    """One recognizable kind of hardcoded secret."""

    name: str
    regex: re.Pattern[str]
    standard: str


_PATTERNS: tuple[_SecretPattern, ...] = (
    _SecretPattern(
        "AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), "CWE-798 Use of Hard-coded Credentials"
    ),
    _SecretPattern(
        "Stripe-style live secret key",
        re.compile(r"sk_live_[A-Za-z0-9]{10,}"),
        "CWE-798 Use of Hard-coded Credentials",
    ),
    _SecretPattern(
        "Slack token",
        re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        "CWE-798 Use of Hard-coded Credentials",
    ),
    _SecretPattern(
        "Private key block",
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
        "CWE-798 Use of Hard-coded Credentials",
    ),
    _SecretPattern(
        "Generic API key assignment",
        re.compile(r"(?i:api[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
        "CWE-798 Use of Hard-coded Credentials",
    ),
)


async def scan_for_secrets(recon: SourceReconResult, bus: EventBus) -> list[Finding]:
    """Scan every discovered file for known hardcoded-secret patterns."""

    await bus.emit(
        "head.started", f"[{_HEAD_NAME}] scanning for hardcoded secrets", head=_HEAD_NAME
    )

    findings: list[Finding] = []
    for file_path in recon.files:
        findings.extend(_scan_file(file_path, len(findings)))

    for finding in findings:
        await bus.emit(
            "head.finding",
            f"[{_HEAD_NAME}] {finding.severity}: {finding.title}",
            head=_HEAD_NAME,
            finding_id=finding.id,
            severity=finding.severity,
        )

    await bus.emit(
        "head.done",
        f"[{_HEAD_NAME}] found {len(findings)} finding(s)",
        head=_HEAD_NAME,
        count=len(findings),
    )
    return findings


def _scan_file(file_path: Path, start_index: int) -> list[Finding]:
    """Scan one file and return every secret it reveals, in line order."""

    try:
        text = file_path.read_text(errors="ignore")
    except OSError:
        return []

    # Keyed by position in the file, so findings read top to bottom.
    matches = sorted(
        (
            (match.start(), pattern_index, occurrence)
            for pattern_index, pattern in enumerate(_PATTERNS)
            for occurrence, match in enumerate(pattern.regex.finditer(text), start=1)
        ),
    )
    return [
        _to_finding(
            _PATTERNS[pattern_index],
            file_path,
            line_number=text.count("\n", 0, position) + 1,
            occurrence=occurrence,
            index=start_index + offset,
        )
        for offset, (position, pattern_index, occurrence) in enumerate(matches, start=1)
    ]


def _occurrence_regex(pattern: _SecretPattern, occurrence: int) -> str:
    """Return a regex that matches a file only if it holds that many such secrets.

    Two secrets of one type in one file need two different proofs, or they look
    like the same finding said twice. Counting tells them apart without ever
    writing a secret's value into the proof. The atomic group `(?>...)` keeps the
    search linear when the file no longer holds enough of them.
    """

    if occurrence == 1:
        return pattern.regex.pattern
    return rf"\A(?s:(?>.*?(?:{pattern.regex.pattern})){{{occurrence}}})"


def _to_finding(
    pattern: _SecretPattern, file_path: Path, *, line_number: int, occurrence: int, index: int
) -> Finding:
    """Build a Finding whose proof is re-reading the file for the pattern."""

    return Finding(
        id=f"{_HEAD_NAME}-{index}",
        title=f"{pattern.name} hardcoded in {file_path.name}:{line_number}",
        severity=Severity.HIGH,
        head=_HEAD_NAME,
        evidence=f"{file_path}:{line_number} matches the pattern for a {pattern.name}.",
        proof=f"Open {file_path} at line {line_number} and confirm the secret is present.",
        recommendation=(
            "Remove the secret from source control, rotate it, and load it from "
            "the environment instead."
        ),
        standard=pattern.standard,
        check=FileCheck(file_path=str(file_path), pattern=_occurrence_regex(pattern, occurrence)),
        verified=False,
    )
