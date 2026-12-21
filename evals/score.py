"""Score a Hydra run against the known-planted vulnerability list.

This is the measurement that proves the tool works, instead of just asserting
it. It runs Hydra against the bundled vulnerable demo app, then compares the
verified findings to `evals/planted.yaml` by attack head, and prints
found / missed / extra plus timing.

Run it with:

    python -m evals.score
"""

from __future__ import annotations

import asyncio
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import yaml

from hydra.core.config import load_settings
from hydra.core.events import EventBus
from hydra.core.models import Target, TargetKind
from hydra.core.run import build_orchestrator

_PLANTED_FILE = Path(__file__).parent / "planted.yaml"
_DEMO_TARGET = Target(kind=TargetKind.WEB, location="http://localhost:3000")


@dataclass(frozen=True, slots=True)
class PlantedVuln:
    """One known vulnerability we expect Hydra to find."""

    id: str
    head: str
    description: str


def _load_planted() -> list[PlantedVuln]:
    """Read the planted-vulnerability list from evals/planted.yaml."""

    data = yaml.safe_load(_PLANTED_FILE.read_text())
    return [PlantedVuln(**item) for item in data["planted"]]


async def _run_and_time(target: Target) -> tuple[list[str], float]:
    """Run Hydra and return (verified finding heads, elapsed seconds)."""

    settings = load_settings()
    bus = EventBus()
    orchestrator = build_orchestrator(settings, bus)

    start = time.monotonic()
    findings = await orchestrator.run(target)
    elapsed = time.monotonic() - start

    return [finding.head for finding in findings], elapsed


def _score(planted: list[PlantedVuln], found_heads: list[str]) -> None:
    """Print found / missed / extra, comparing by attack head."""

    remaining = list(found_heads)
    found: list[PlantedVuln] = []
    missed: list[PlantedVuln] = []
    for vuln in planted:
        if vuln.head in remaining:
            remaining.remove(vuln.head)
            found.append(vuln)
        else:
            missed.append(vuln)

    print(f"\nFound {len(found)}/{len(planted)} planted vulnerabilities:")
    for vuln in found:
        print(f"  [x] {vuln.id}: {vuln.description}")
    for vuln in missed:
        print(f"  [ ] {vuln.id}: {vuln.description}  (MISSED)")
    extra = _grouped_with_counts(remaining)
    if extra:
        print(f"\n{len(extra)} extra head(s) not in the planted list: {extra}")


def _grouped_with_counts(heads: list[str]) -> list[str]:
    """Collapse repeated head names into one 'name (xN)' entry each.

    A single planted bug is matched by one finding, but a deterministic head
    like security_headers can legitimately raise several findings for that
    one bug (one per missing header) — those shouldn't look like N separate
    unexpected heads.
    """

    counts = Counter(heads)
    return [name if count == 1 else f"{name} (x{count})" for name, count in counts.items()]


async def main() -> None:
    """Run the eval and print the score."""

    planted = _load_planted()
    found_heads, elapsed = await _run_and_time(_DEMO_TARGET)
    _score(planted, found_heads)
    print(f"\nRun time: {elapsed:.1f}s")


if __name__ == "__main__":
    asyncio.run(main())
