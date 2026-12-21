"""Tests for APK manifest parsing and the deterministic exposure head.

These build a manifest tree directly with lxml rather than a real compiled
APK, so the manifest-reading logic can be tested without Android build
tooling. `build_recon_result` is the public seam that makes this possible.
"""

from __future__ import annotations

from lxml import etree

from hydra.attackers.apk_exposure import condition_holds, scan_apk_exposure
from hydra.core.events import EventBus
from hydra.core.models import ApkCheck
from hydra.recon.apk import build_recon_result

_MANIFEST_XML = """
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:debuggable="true" android:allowBackup="true"
               android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true"/>
    <provider android:name=".ExportedProvider" android:exported="true"/>
    <service android:name=".GuardedService" android:exported="true"
             android:permission="com.example.PRIVATE"/>
    <receiver android:name=".ImplicitReceiver">
      <intent-filter/>
    </receiver>
    <activity android:name=".UnexportedActivity" android:exported="false"/>
  </application>
</manifest>
"""


def _recon():
    manifest = etree.fromstring(_MANIFEST_XML.encode())
    return build_recon_result(
        package="com.example.app",
        min_sdk_version=21,
        target_sdk_version=33,
        requested_permissions=["android.permission.READ_SMS", "android.permission.INTERNET"],
        manifest=manifest,
    )


def test_build_recon_result_reads_application_flags() -> None:
    recon = _recon()

    assert recon.debuggable is True
    assert recon.allow_backup is True
    assert recon.uses_cleartext_traffic is True


def test_build_recon_result_finds_exported_components() -> None:
    recon = _recon()

    by_name = {component.name: component for component in recon.exported_components}
    assert ".MainActivity" in by_name
    assert ".ExportedProvider" in by_name
    assert ".ImplicitReceiver" in by_name  # implicit via intent-filter
    assert ".UnexportedActivity" not in by_name

    # Exported but guarded by a permission — still exported, just not a bare finding.
    assert ".GuardedService" in by_name
    assert by_name[".GuardedService"].has_permission_guard is True
    assert by_name[".MainActivity"].has_permission_guard is False


async def test_scan_apk_exposure_flags_debuggable_and_unguarded_provider() -> None:
    recon = _recon()
    findings = await scan_apk_exposure(recon, "/tmp/app.apk", EventBus())

    titles = {finding.title for finding in findings}
    assert any("debuggable" in title for title in titles)
    assert any("ExportedProvider" in title for title in titles)
    assert any("READ_SMS" in title for title in findings_evidence(findings))


def findings_evidence(findings) -> list[str]:
    return [finding.evidence for finding in findings]


async def test_scan_apk_exposure_check_can_be_reproduced_via_condition_holds() -> None:
    recon = _recon()
    findings = await scan_apk_exposure(recon, "/tmp/app.apk", EventBus())

    debuggable_finding = next(f for f in findings if f.id == "apk_exposure-debuggable")
    assert isinstance(debuggable_finding.check, ApkCheck)
    assert debuggable_finding.check.apk_path == "/tmp/app.apk"
    assert condition_holds(recon, debuggable_finding.check.condition_id) is True
    assert condition_holds(recon, "no_such_condition") is False
