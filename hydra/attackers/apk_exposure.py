"""Deterministic manifest/permission exposure checks for an APK target.

Like `source_secrets`, this never calls the model. Whether an app is
debuggable, backs itself up, allows cleartext traffic, exports a component
without a permission guard, or requests a sensitive permission is a plain
read of the manifest — a solved problem that deterministic logic handles
better, faster and more reliably than an LLM call.
"""

from __future__ import annotations

from hydra.core.events import EventBus
from hydra.core.models import ApkCheck, Finding, Severity
from hydra.recon.apk import APKReconResult, ExposedComponent

_HEAD_NAME = "apk_exposure"

# A short, well-known slice of AOSP permissions that are worth flagging when
# requested: broad access to messages, call logs, storage or location.
_SENSITIVE_PERMISSIONS = (
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW",
)


async def scan_apk_exposure(recon: APKReconResult, apk_path: str, bus: EventBus) -> list[Finding]:
    """Turn manifest/permission red flags into findings."""

    await bus.emit("head.started", f"[{_HEAD_NAME}] inspecting {recon.package}", head=_HEAD_NAME)

    findings = _manifest_findings(recon, apk_path) + _permission_findings(recon, apk_path)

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


def _manifest_findings(recon: APKReconResult, apk_path: str) -> list[Finding]:
    """Findings from top-level <application> attributes and exported components."""

    findings: list[Finding] = []

    if recon.debuggable:
        findings.append(
            _finding(
                recon,
                apk_path,
                condition_id="debuggable",
                title="android:debuggable is set to true",
                severity=Severity.HIGH,
                evidence=f'{recon.package}\'s <application> tag sets android:debuggable="true".',
                recommendation="Remove android:debuggable from the release manifest; it lets "
                "anyone attach a debugger to the running app and read its memory.",
                standard="CWE-489 Active Debug Code",
            )
        )

    if recon.allow_backup:
        findings.append(
            _finding(
                recon,
                apk_path,
                condition_id="allow_backup",
                title="android:allowBackup is enabled",
                severity=Severity.MEDIUM,
                evidence=f"{recon.package} allows its data to be extracted via adb backup.",
                recommendation='Set android:allowBackup="false", or scope a backup rules '
                "file so sensitive files are excluded.",
                standard="CWE-530 Exposure of Backup File to an Unauthorized Control Sphere",
            )
        )

    if recon.uses_cleartext_traffic:
        by_default = recon.cleartext_allowed_by_default
        reason = (
            "does not set android:usesCleartextTraffic, and its target Android version "
            "allows plaintext HTTP by default"
            if by_default
            else "permits plaintext HTTP"
        )
        findings.append(
            _finding(
                recon,
                apk_path,
                condition_id="uses_cleartext_traffic",
                title="Cleartext traffic is allowed by default"
                if by_default
                else "android:usesCleartextTraffic is enabled",
                severity=Severity.MEDIUM,
                evidence=f"{recon.package} {reason}, exposing traffic to on-path interception.",
                recommendation="Set usesCleartextTraffic to false and move all endpoints to "
                "HTTPS, or scope cleartext exceptions with a network security config.",
                standard="CWE-319 Cleartext Transmission of Sensitive Information",
            )
        )

    for component in recon.exported_components:
        if not _is_unguarded(component):
            continue
        severity = Severity.HIGH if component.kind == "provider" else Severity.MEDIUM
        findings.append(
            _finding(
                recon,
                apk_path,
                condition_id=f"exported:{component.kind}:{component.name}",
                title=f"Exported {component.kind} {component.name} has no permission guard",
                severity=severity,
                evidence=f"{component.name} ({component.kind}) is exported without a "
                "permission that keeps other apps out, so any app on the device can reach it.",
                recommendation='Set android:exported="false" if the component is not meant '
                "for other apps, or guard it with a signature-level permission.",
                standard="CWE-926 Improper Export of Android Application Components",
            )
        )

    return findings


def _permission_findings(recon: APKReconResult, apk_path: str) -> list[Finding]:
    """Findings from sensitive permissions the app requests."""

    return [
        _finding(
            recon,
            apk_path,
            condition_id=f"permission:{permission}",
            title=f"Requests sensitive permission {permission.rsplit('.', 1)[-1]}",
            severity=Severity.INFO,
            evidence=f"{recon.package} requests {permission}.",
            recommendation="Confirm the app genuinely needs this permission and requests it "
            "at the point of use rather than unconditionally at install.",
            standard="CWE-250 Execution with Unnecessary Privileges",
        )
        for permission in recon.requested_permissions
        if permission in _SENSITIVE_PERMISSIONS
    ]


def _finding(
    recon: APKReconResult,
    apk_path: str,
    *,
    condition_id: str,
    title: str,
    severity: Severity,
    evidence: str,
    recommendation: str,
    standard: str,
) -> Finding:
    """Build a Finding whose proof is re-parsing the APK for the same condition."""

    return Finding(
        id=f"{_HEAD_NAME}-{condition_id}",
        title=title,
        severity=severity,
        head=_HEAD_NAME,
        evidence=evidence,
        proof=f"Re-parse the manifest and confirm '{condition_id}' still holds.",
        recommendation=recommendation,
        standard=standard,
        check=ApkCheck(apk_path=apk_path, condition_id=condition_id),
        verified=False,
    )


def _is_unguarded(component: ExposedComponent) -> bool:
    """True if other apps can reach the component and it isn't just the launcher."""

    return not component.has_permission_guard and not component.is_launcher


def condition_holds(recon: APKReconResult, condition_id: str) -> bool:
    """Re-check whether a previously found condition is still true.

    Used by the verifier after it re-inspects the APK from scratch, so a
    finding only ships if the condition genuinely still holds.
    """

    if condition_id == "debuggable":
        return recon.debuggable
    if condition_id == "allow_backup":
        return recon.allow_backup
    if condition_id == "uses_cleartext_traffic":
        return recon.uses_cleartext_traffic
    if condition_id.startswith("exported:"):
        _, kind, name = condition_id.split(":", 2)
        return any(
            component.kind == kind and component.name == name and _is_unguarded(component)
            for component in recon.exported_components
        )
    if condition_id.startswith("permission:"):
        permission = condition_id.split(":", 1)[1]
        return permission in recon.requested_permissions
    return False
