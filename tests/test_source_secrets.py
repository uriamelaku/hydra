"""Tests for the source-directory recon and secret-scanning head."""

from __future__ import annotations

from pathlib import Path

from hydra.attackers.source_secrets import scan_for_secrets
from hydra.core.events import EventBus
from hydra.core.models import FileCheck, Target, TargetKind
from hydra.recon.source import scan_directory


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
