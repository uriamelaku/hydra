"""Tests for the source-directory recon and secret-scanning head."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from hydra.attackers.source_secrets import scan_for_secrets
from hydra.core.dedup import dedupe_by_check
from hydra.core.events import Event, EventBus
from hydra.core.models import FileCheck, Finding, Target, TargetKind
from hydra.recon.source import scan_directory
from hydra.verify import Verifier


async def test_scan_directory_finds_files_and_skips_ignored_dirs(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hi')")
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "lib.js").write_text("ignored")

    target = Target(kind=TargetKind.SOURCE, location=str(tmp_path))
    result = await scan_directory(target, EventBus())

    names = {path.name for path in result.files}
    assert "app.py" in names
    assert "lib.js" not in names


async def test_scan_for_secrets_finds_aws_key(tmp_path: Path) -> None:
    secret_file = tmp_path / "settings.py"
    secret_file.write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n')

    target = Target(kind=TargetKind.SOURCE, location=str(tmp_path))
    recon = await scan_directory(target, EventBus())
    findings = await scan_for_secrets(recon, EventBus())

    assert len(findings) == 1
    finding = findings[0]
    assert finding.head == "source_secrets"
    assert isinstance(finding.check, FileCheck)
    assert finding.check.file_path == str(secret_file)


async def test_scan_for_secrets_has_no_false_positive_on_clean_file(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def add(a, b):\n    return a + b\n")

    target = Target(kind=TargetKind.SOURCE, location=str(tmp_path))
    recon = await scan_directory(target, EventBus())
    findings = await scan_for_secrets(recon, EventBus())

    assert findings == []


async def _scan(root: Path) -> list[Finding]:
    """Run recon, the secrets head and dedup over a folder, as a real run does."""

    target = Target(kind=TargetKind.SOURCE, location=str(root))
    recon = await scan_directory(target, EventBus())
    return dedupe_by_check(await scan_for_secrets(recon, EventBus()))


async def _verified(root: Path, findings: list[Finding]) -> list[Finding]:
    """Re-run the proofs of the findings, as a real run does."""

    target = Target(kind=TargetKind.SOURCE, location=str(root))
    async with httpx.AsyncClient() as client:
        return await Verifier(EventBus()).verify(target, findings, client)


async def test_two_secrets_of_one_type_in_one_file_are_both_kept(tmp_path: Path) -> None:
    first, second = "AKIA" + "A" * 16, "AKIA" + "B" * 16
    secret_file = tmp_path / "settings.py"
    secret_file.write_text(f'ONE = "{first}"\n\nTWO = "{second}"; THREE = "{first}"\n')

    findings = await _scan(tmp_path)

    lines = [finding.title.rsplit(":", 1)[1] for finding in findings]
    assert lines == ["1", "3", "3"]
    assert len(await _verified(tmp_path, findings)) == 3
    assert first not in repr(findings) and second not in repr(findings)

    # Once one is removed, only as many findings reproduce as secrets remain.
    secret_file.write_text(f'ONE = "{first}"\nTWO = "{second}"\n')
    assert len(await _verified(tmp_path, findings)) == 2


async def test_two_generic_api_keys_in_one_file_are_both_kept(tmp_path: Path) -> None:
    body = "x1" * 10
    (tmp_path / "settings.py").write_text(f'API_KEY = "{body}"\napi_key = "{body}2"\n')

    findings = await _scan(tmp_path)

    assert len(await _verified(tmp_path, findings)) == 2


@pytest.mark.parametrize("folder", ["build", "dist", "venv"])
async def test_a_project_stored_under_a_skipped_name_is_still_scanned(
    tmp_path: Path, folder: str
) -> None:
    project = tmp_path / folder / "project"
    (project / folder).mkdir(parents=True)
    (project / "app.py").write_text("x = 1")
    (project / folder / "output.py").write_text("x = 1")

    target = Target(kind=TargetKind.SOURCE, location=str(project))
    result = await scan_directory(target, EventBus())

    assert [path.name for path in result.files] == ["app.py"]


async def test_reaching_a_scan_limit_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hydra.recon.source._MAX_FILES", 2)
    monkeypatch.setattr("hydra.recon.source._MAX_FILE_BYTES", 10)
    for number in range(5):
        (tmp_path / f"small{number}.py").write_text("x")
    (tmp_path / "large.py").write_text("x" * 11)
    events: list[Event] = []
    bus = EventBus()
    bus.subscribe(events.append)

    result = await scan_directory(Target(TargetKind.SOURCE, str(tmp_path)), bus)

    assert len(result.files) == 2
    assert result.skipped_files == events[-1].data["skipped_files"] == 4
    assert len(result.limits) == 2
    assert result.limits == events[-1].data["limits"]
    assert all(limit in events[-1].message for limit in result.limits)


async def test_no_limit_is_reported_for_a_small_project(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1")

    result = await scan_directory(Target(TargetKind.SOURCE, str(tmp_path)), EventBus())

    assert result.limits == []
    assert result.skipped_files == 0
