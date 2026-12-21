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


async def scan_directory(target: Target, bus: EventBus) -> SourceReconResult:
    """Walk the target directory and collect files worth scanning."""

    root = Path(target.location)
    await bus.emit("recon.source.started", f"scanning {root}")

    files = [path for path in _walk(root) if _worth_scanning(path)][:_MAX_FILES]

    await bus.emit("recon.source.done", f"found {len(files)} file(s) to scan", count=len(files))
    return SourceReconResult(files=files)


def _walk(root: Path) -> list[Path]:
    """List every file under root, skipping known non-source directories."""

    return [path for path in root.rglob("*") if path.is_file() and not _in_skip_dir(path)]


def _in_skip_dir(path: Path) -> bool:
    """True if any part of the path is a directory we never scan."""

    return any(part in _SKIP_DIRS for part in path.parts)


def _worth_scanning(path: Path) -> bool:
    """True if the file is small enough to read and scan."""

    try:
        return path.stat().st_size <= _MAX_FILE_BYTES
    except OSError:
        return False
