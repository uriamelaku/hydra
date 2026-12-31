"""Recon for source-directory targets: list the text files worth scanning.

A source-directory target has no network surface to fingerprint or crawl.
Its "recon" is simply walking the tree, skipping build artifacts and
dependency folders, and bounding the scan so a huge repo stays fast.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from hydra.core.events import EventBus
from hydra.core.models import Target

# Directories never worth scanning: dependencies, build output, VCS metadata.
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}

# Keeps a huge repo scan fast and bounded.
_MAX_FILE_BYTES = 1_000_000
_MAX_FILES = 2000


@dataclass(slots=True)
class SourceReconResult:
    """The text files found under the target directory, worth scanning."""

    files: list[Path] = field(default_factory=list)
    #: How many files were found but not scanned, because of a limit below.
    skipped_files: int = 0
    #: One short text per limit that was reached. Empty means nothing was cut.
    limits: list[str] = field(default_factory=list)


async def scan_directory(target: Target, bus: EventBus) -> SourceReconResult:
    """Walk the target directory and collect files worth scanning."""

    root = Path(target.location)
    await bus.emit("recon.source.started", f"scanning {root}")

    result = _apply_limits(_walk(root))

    await bus.emit(
        "recon.source.done",
        "; ".join([f"found {len(result.files)} file(s) to scan", *result.limits]),
        count=len(result.files),
        skipped_files=result.skipped_files,
        limits=result.limits,
    )
    return result


def _apply_limits(found: list[Path]) -> SourceReconResult:
    """Keep the files within the scan limits, and record what the limits cut."""

    small_enough = [path for path in found if _worth_scanning(path)]
    files = small_enough[:_MAX_FILES]
    too_large = len(found) - len(small_enough)
    over_count = len(small_enough) - len(files)

    limits: list[str] = []
    if too_large:
        limits.append(f"{too_large} file(s) unreadable or over {_MAX_FILE_BYTES:,} bytes skipped")
    if over_count:
        limits.append(f"stopped at the {_MAX_FILES:,}-file limit, {over_count} file(s) skipped")
    return SourceReconResult(files=files, skipped_files=too_large + over_count, limits=limits)


def _walk(root: Path) -> list[Path]:
    """List every file under root, skipping known non-source directories."""

    return [path for path in root.rglob("*") if path.is_file() and not _in_skip_dir(path, root)]


def _in_skip_dir(path: Path, root: Path) -> bool:
    """True if the file sits in a directory we never scan, inside the target.

    Folders above the target don't count: a project may itself live under "build".
    """

    return any(part in _SKIP_DIRS for part in path.relative_to(root).parent.parts)


def _worth_scanning(path: Path) -> bool:
    """True if the file is small enough to read and scan."""

    try:
        return path.stat().st_size <= _MAX_FILE_BYTES
    except OSError:
        return False
