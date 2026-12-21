"""Recon for APK targets: inspect the manifest and permissions via androguard.

No Android SDK, emulator or decompiler is needed — androguard parses the
APK's binary manifest and metadata directly, in pure Python, without running
a single line of the app's own code. `androguard` is only imported here and
in `hydra.attackers.apk_exposure`, and only lazily, so the web and
source-directory pipelines never pay for it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from hydra.core.events import EventBus
from hydra.core.models import Target

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# Component tags that can be reached from outside the app when exported.
_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


@dataclass(frozen=True, slots=True)
class ExposedComponent:
    """One manifest component that other apps can reach when it is exported."""

    kind: str
    name: str
    has_permission_guard: bool


@dataclass(slots=True)
class APKReconResult:
    """What Hydra learned about the APK without running or decompiling it."""

    package: str
    min_sdk_version: int | None = None
    target_sdk_version: int | None = None
    requested_permissions: list[str] = field(default_factory=list)
    debuggable: bool = False
    allow_backup: bool = True  # Android's own default when the attribute is absent.
    uses_cleartext_traffic: bool = False
    exported_components: list[ExposedComponent] = field(default_factory=list)


async def inspect_apk(target: Target, bus: EventBus) -> APKReconResult:
    """Parse the APK's manifest and permissions; never executes any app code."""

    await bus.emit("recon.apk.started", f"inspecting {target.location}")
    result = inspect_apk_sync(target.location)
    await bus.emit(
        "recon.apk.done",
        f"{result.package}: {len(result.exported_components)} exported component(s), "
        f"{len(result.requested_permissions)} permission(s) requested",
        package=result.package,
    )
    return result


def inspect_apk_sync(apk_path: str) -> APKReconResult:
    """Synchronous APK inspection, shared by recon and the verifier's re-check."""

    from androguard.core.apk import APK  # lazy: keeps this dependency opt-in

    apk = APK(apk_path)
    return build_recon_result(
        package=apk.get_package() or "unknown",
        min_sdk_version=_as_int(apk.get_min_sdk_version()),
        target_sdk_version=_as_int(apk.get_target_sdk_version()),
        requested_permissions=list(apk.get_permissions()),
        manifest=apk.get_android_manifest_xml(),
    )


def build_recon_result(
    *,
    package: str,
    min_sdk_version: int | None,
    target_sdk_version: int | None,
    requested_permissions: list[str],
    manifest: Any,
) -> APKReconResult:
    """Build the result from already-extracted fields plus the manifest tree.

    Pulled apart from `inspect_apk_sync` so the manifest-reading logic below
    can be exercised in tests against a hand-built manifest tree, without
    needing a real compiled APK on disk.
    """

    application = manifest.find("application") if manifest is not None else None
    return APKReconResult(
        package=package,
        min_sdk_version=min_sdk_version,
        target_sdk_version=target_sdk_version,
        requested_permissions=requested_permissions,
        debuggable=_bool_attr(application, "debuggable"),
        allow_backup=_bool_attr(application, "allowBackup", default=True),
        uses_cleartext_traffic=_bool_attr(application, "usesCleartextTraffic"),
        exported_components=_exposed_components(manifest) if manifest is not None else [],
    )


def _exposed_components(manifest: Any) -> list[ExposedComponent]:
    """Every component the manifest marks, or implies, as exported."""

    components: list[ExposedComponent] = []
    for tag in _COMPONENT_TAGS:
        for element in manifest.iter(tag):
            if _is_exported(element):
                components.append(
                    ExposedComponent(
                        kind=tag,
                        name=element.get(f"{_ANDROID_NS}name", "?"),
                        has_permission_guard=element.get(f"{_ANDROID_NS}permission") is not None,
                    )
                )
    return components


def _is_exported(element: Any) -> bool:
    """True if the component is reachable by other apps.

    Mirrors Android's own pre-API-31 default: a component is exported if
    explicitly marked so, or implicitly when it declares an intent filter and
    does not explicitly opt out. From API 31 onward Android requires the
    attribute to be stated explicitly; we still flag the implicit case, since
    it is the more conservative and still the more common real-world shape.
    """

    exported_attr: str | None = element.get(f"{_ANDROID_NS}exported")
    if exported_attr is not None:
        return exported_attr.lower() == "true"
    return element.find("intent-filter") is not None


def _bool_attr(element: Any, local_name: str, default: bool = False) -> bool:
    """Read a boolean `android:`-namespaced attribute, or fall back to default."""

    if element is None:
        return default
    value: str | None = element.get(f"{_ANDROID_NS}{local_name}")
    if value is None:
        return default
    return value.lower() == "true"


def _as_int(value: object) -> int | None:
    """Best-effort int conversion; androguard returns SDK versions as strings."""

    if not isinstance(value, (str, int)):
        return None
    try:
        return int(value)
    except ValueError:
        return None
