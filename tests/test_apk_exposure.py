"""Tests for APK manifest parsing and the deterministic exposure head.

These build a manifest tree directly with lxml rather than a real compiled
APK, so the manifest-reading logic can be tested without Android build
tooling. `build_recon_result` is the public seam that makes this possible.
"""

from __future__ import annotations

import pytest
from lxml import etree

from hydra.attackers.apk_exposure import condition_holds, scan_apk_exposure
from hydra.core.events import EventBus
from hydra.core.models import ApkCheck
from hydra.recon.apk import APKReconResult, build_recon_result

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


def _recon_of(
    components: str = "",
    *,
    application: str = 'android:allowBackup="false"',
    permissions: str = "",
    target_sdk: int | None = 33,
    min_sdk: int | None = 21,
) -> APKReconResult:
    """Build recon from a small manifest holding only what one test needs."""

    xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        f"{permissions}<application {application}>{components}</application></manifest>"
    )
    return build_recon_result(
        package="com.example.app",
        min_sdk_version=min_sdk,
        target_sdk_version=target_sdk,
        requested_permissions=[],
        manifest=etree.fromstring(xml.encode()),
    )


async def _titles(recon: APKReconResult) -> list[str]:
    """Return the titles of what the head reports."""

    return [finding.title for finding in await scan_apk_exposure(recon, "a.apk", EventBus())]


_LAUNCHER_FILTER = (
    '<intent-filter><action android:name="android.intent.action.MAIN"/>'
    '<category android:name="android.intent.category.LAUNCHER"/></intent-filter>'
)
_LINK_FILTER = (
    '<intent-filter><action android:name="android.intent.action.VIEW"/>'
    '<data android:scheme="demo"/></intent-filter>'
)


def _activity(filters: str) -> str:
    return f'<activity android:name=".Main" android:exported="true">{filters}</activity>'


async def test_the_normal_launcher_activity_is_not_reported() -> None:
    recon = _recon_of(_activity(_LAUNCHER_FILTER))

    assert await _titles(recon) == []
    assert condition_holds(recon, "exported:activity:.Main") is False


async def test_a_launcher_activity_that_also_opens_links_is_reported() -> None:
    recon = _recon_of(_activity(_LAUNCHER_FILTER + _LINK_FILTER))

    assert await _titles(recon) == ["Exported activity .Main has no permission guard"]
    assert condition_holds(recon, "exported:activity:.Main") is True


@pytest.mark.parametrize(
    ("target_sdk", "min_sdk", "application", "reported"),
    [
        (27, 21, "", True),
        (28, 21, "", False),
        (None, 21, "", True),
        (None, 28, "", False),
        (27, 21, 'android:usesCleartextTraffic="false"', False),
        (33, 21, 'android:usesCleartextTraffic="true"', True),
        (27, 21, 'android:networkSecurityConfig="@xml/network"', False),
    ],
)
async def test_cleartext_is_judged_by_the_target_android_version(
    target_sdk: int | None, min_sdk: int, application: str, reported: bool
) -> None:
    recon = _recon_of(
        application=f'android:allowBackup="false" {application}',
        target_sdk=target_sdk,
        min_sdk=min_sdk,
    )

    assert any("leartext" in title for title in await _titles(recon)) is reported
    assert condition_holds(recon, "uses_cleartext_traffic") is reported


@pytest.mark.parametrize(
    ("permission", "level", "guarded"),
    [
        ("com.example.MINE", 'android:protectionLevel="signature"', True),
        ("com.example.MINE", 'android:protectionLevel="0x2"', True),
        ("com.example.MINE", 'android:protectionLevel="0x12"', True),
        ("com.example.MINE", 'android:protectionLevel="dangerous"', True),
        ("com.example.MINE", 'android:protectionLevel="normal"', False),
        ("com.example.MINE", 'android:protectionLevel="0x0"', False),
        ("com.example.MINE", "", False),
        ("android.permission.INTERNET", None, False),
        ("android.permission.BIND_JOB_SERVICE", None, True),
        ("com.other.app.THEIRS", None, True),
        ("", None, False),
    ],
)
def test_only_a_permission_that_keeps_other_apps_out_is_a_guard(
    permission: str, level: str | None, guarded: bool
) -> None:
    declared = "" if level is None else f'<permission android:name="{permission}" {level}/>'
    service = (
        f'<service android:name=".S" android:exported="true" android:permission="{permission}"/>'
    )

    component = _recon_of(service, permissions=declared).exported_components[0]

    assert component.has_permission_guard is guarded


@pytest.mark.parametrize(
    ("attributes", "guarded"),
    [
        ('android:readPermission="com.x.R" android:writePermission="com.x.W"', True),
        ('android:readPermission="com.x.R"', False),
        ('android:permission="com.x.P"', True),
    ],
)
def test_a_provider_needs_both_reading_and_writing_guarded(attributes: str, guarded: bool) -> None:
    provider = f'<provider android:name=".P" android:exported="true" {attributes}/>'

    assert _recon_of(provider).exported_components[0].has_permission_guard is guarded


def test_a_component_inherits_the_permission_of_its_application() -> None:
    recon = _recon_of(
        '<service android:name=".S" android:exported="true"/>',
        application='android:permission="com.x.P"',
    )

    assert recon.exported_components[0].has_permission_guard is True
