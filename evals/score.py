"""Score a Hydra run against the known-planted vulnerability list.

This is the measurement that proves the tool works, instead of just asserting
it. It runs Hydra against the bundled vulnerable demo app, then compares the
verified findings to `evals/planted.yaml` and prints found / missed / extra
plus timing.

A finding counts for a planted bug only if it came from the same head AND its
reproducible proof points at the planted location (see `planted.yaml`). The
process exits non-zero when anything is missed, so CI can gate on it.

Under the default mock model the "model" answers are scripted to match the
demo app, so a mock score only proves the pipeline is wired together; it says
nothing about detection quality. Set HYDRA_LLM to a real provider to measure
that.

Run it with:

    python -m evals.score
"""

from __future__ import annotations

import asyncio
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import yaml

from hydra.core.config import load_settings
from hydra.core.events import EventBus
from hydra.core.models import Finding, ProofCheck, Target, TargetKind
from hydra.core.run import build_orchestrator

_PLANTED_FILE = Path(__file__).parent / "planted.yaml"
_DEMO_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")
_EXIT_ALL_FOUND = 0
_EXIT_MISSED = 1


@dataclass(frozen=True, slots=True)
class PlantedVuln:
    """One known vulnerability we expect Hydra to find."""

    id: str
    head: str
    description: str
    #: Text that must appear in the finding's proof location (path or missing header).
    match: str


@dataclass(frozen=True, slots=True)
class Score:
    """The outcome of comparing verified findings to the planted list."""

    found: list[PlantedVuln]
    missed: list[PlantedVuln]
    extra: list[Finding]


def load_planted(path: Path = _PLANTED_FILE) -> list[PlantedVuln]:
    """Read the planted-vulnerability list from a YAML file."""

    data = yaml.safe_load(path.read_text())
    return [PlantedVuln(**item) for item in data["planted"]]


def proof_location(finding: Finding) -> str:
    """Return the request path and missing header a finding's proof checks."""

    check = finding.check
    if not isinstance(check, ProofCheck):
        return ""
    return f"{check.path} {check.expect_header_missing or ''}"


def matches(vuln: PlantedVuln, finding: Finding) -> bool:
    """True if the finding is evidence of this specific planted bug."""

    return finding.head == vuln.head and vuln.match in proof_location(finding)


def score(planted: list[PlantedVuln], findings: list[Finding]) -> Score:
    """Pair each planted bug with at most one matching verified finding."""

    remaining = list(findings)
    found: list[PlantedVuln] = []
    missed: list[PlantedVuln] = []
    for vuln in planted:
        hit = next((finding for finding in remaining if matches(vuln, finding)), None)
        if hit is None:
            missed.append(vuln)
            continue
        remaining.remove(hit)
        found.append(vuln)
    return Score(found=found, missed=missed, extra=remaining)


async def _run_and_time(target: Target) -> tuple[list[Finding], float, bool]:
    """Run Hydra and return (verified findings, elapsed seconds, is demo mode)."""

    settings = load_settings()
    bus = EventBus()
    orchestrator = build_orchestrator(settings, bus)

    start = time.monotonic()
    findings = await orchestrator.run(target)
    elapsed = time.monotonic() - start
    return findings, elapsed, settings.is_demo


def _print_score(result: Score, total: int) -> None:
    """Print found / missed / extra in a readable list."""

    print(f"\nFound {len(result.found)}/{total} planted vulnerabilities:")
    for vuln in result.found:
        print(f"  [x] {vuln.id}: {vuln.description}")
    for vuln in result.missed:
        print(f"  [ ] {vuln.id}: {vuln.description}  (MISSED)")
    extra = _grouped_with_counts([finding.head for finding in result.extra])
    if extra:
        print(f"\n{len(result.extra)} extra finding(s) not matched to a planted bug: {extra}")


def _grouped_with_counts(heads: list[str]) -> list[str]:
    """Collapse repeated head names into one 'name (xN)' entry each.

    A deterministic head like security_headers legitimately raises several
    findings for one planted bug (one per missing header); listing them as
    'security_headers (x5)' keeps the output readable.
    """

    counts = Counter(heads)
    return [name if count == 1 else f"{name} (x{count})" for name, count in counts.items()]


async def main() -> int:
    """Run the eval, print the score and return the process exit code."""

    planted = load_planted()
    findings, elapsed, is_demo = await _run_and_time(_DEMO_TARGET)
    result = score(planted, findings)
    if is_demo:
        print(
            "\nNOTE: mock model. Its answers are scripted for this demo app, so this "
            "score checks the pipeline only, not detection quality."
        )
    _print_score(result, len(planted))
    print(f"\nRun time: {elapsed:.1f}s")
    return _EXIT_MISSED if result.missed else _EXIT_ALL_FOUND


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
