"""Recon for APK targets: inspect the manifest and permissions via androguard.

No Android SDK, emulator or decompiler is needed — androguard parses the
APK's binary manifest and metadata directly, in pure Python, without running
a single line of the app's own code. `androguard` is only imported here and
in `hydra.attackers.apk_exposure`, and only lazily, so the web and
source-directory pipelines never pay for it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cache
from typing import Any

from hydra.core.events import EventBus
from hydra.core.models import Target

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# Component tags that can be reached from outside the app when exported.
_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

_LAUNCHER_ACTION = "android.intent.action.MAIN"
_LAUNCHER_CATEGORIES = {
    "android.intent.category.LAUNCHER",
    "android.intent.category.LEANBACK_LAUNCHER",
}

# Apps targeting this Android version or later block cleartext traffic by default.
_CLEARTEXT_BLOCKED_SINCE_SDK = 28

# Which Android version's own permissions to look protection levels up in.
_PLATFORM_PERMISSIONS_SDK = 36

# The low bits of a compiled protectionLevel hold its base level; 0 is "normal".
_PROTECTION_BASE_MASK = 0xF
_PROTECTION_NORMAL = "normal"


@dataclass(frozen=True, slots=True)
class ExposedComponent:
    """One manifest component that other apps can reach when it is exported."""

    kind: str
    name: str
    #: True only for a permission that other apps don't simply receive on request.
    has_permission_guard: bool
    #: True for the app's home-screen entry point, which has to be exported.
    is_launcher: bool = False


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
    #: True when cleartext is allowed by Android's default, not by the manifest.
    cleartext_allowed_by_default: bool = False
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
    cleartext_by_default = _cleartext_allowed_by_default(
        application, min_sdk_version, target_sdk_version
    )
    return APKReconResult(
        package=package,
        min_sdk_version=min_sdk_version,
        target_sdk_version=target_sdk_version,
        requested_permissions=requested_permissions,
        debuggable=_bool_attr(application, "debuggable"),
        allow_backup=_bool_attr(application, "allowBackup", default=True),
        uses_cleartext_traffic=_bool_attr(
            application, "usesCleartextTraffic", default=cleartext_by_default
        ),
        cleartext_allowed_by_default=cleartext_by_default,
        exported_components=_exposed_components(manifest) if manifest is not None else [],
    )


def _cleartext_allowed_by_default(
    application: Any, min_sdk_version: int | None, target_sdk_version: int | None
) -> bool:
    """True if the manifest is silent on cleartext and Android's default allows it.

    A missing target version means the minimum one, and a missing minimum means 1.
    With a network security config the answer lives in that file, so nothing is
    claimed from the manifest alone.
    """

    if application is None:
        return False
    for attribute in ("usesCleartextTraffic", "networkSecurityConfig"):
        if application.get(f"{_ANDROID_NS}{attribute}") is not None:
            return False
    return (target_sdk_version or min_sdk_version or 1) < _CLEARTEXT_BLOCKED_SINCE_SDK


def _exposed_components(manifest: Any) -> list[ExposedComponent]:
    """Every component the manifest marks, or implies, as exported."""

    declared_levels = _declared_protection_levels(manifest)
    application = manifest.find("application")
    components: list[ExposedComponent] = []
    for tag in _COMPONENT_TAGS:
        for element in manifest.iter(tag):
            if _is_exported(element):
                components.append(
                    ExposedComponent(
                        kind=tag,
                        name=element.get(f"{_ANDROID_NS}name", "?"),
                        has_permission_guard=_has_permission_guard(
                            element, application, declared_levels
                        ),
                        is_launcher=_is_plain_launcher(element),
                    )
                )
    return components


def _is_plain_launcher(element: Any) -> bool:
    """True if the component's only entry point is the home-screen launcher.

    An activity that also accepts other intents, such as links, is not exempt:
    those take input from other apps.
    """

    filters = element.findall("intent-filter")
    return bool(filters) and all(map(_is_launcher_filter, filters))


def _is_launcher_filter(intent_filter: Any) -> bool:
    """True if the intent filter is the standard home-screen launcher one."""

    actions = {action.get(f"{_ANDROID_NS}name") for action in intent_filter.findall("action")}
    categories = {item.get(f"{_ANDROID_NS}name") for item in intent_filter.findall("category")}
    has_data = intent_filter.find("data") is not None
    return (
        actions == {_LAUNCHER_ACTION} and bool(categories & _LAUNCHER_CATEGORIES) and not has_data
    )


def _has_permission_guard(
    element: Any, application: Any, declared_levels: dict[str, str | None]
) -> bool:
    """True if every way into the component needs a permission that is a real barrier.

    A component without its own permission inherits the application's. A provider
    can name separate read and write permissions, and both sides must be guarded.
    """

    inherited = application.get(f"{_ANDROID_NS}permission") if application is not None else None
    general = element.get(f"{_ANDROID_NS}permission") or inherited
    required = [general]
    if element.tag == "provider":
        required = [
            element.get(f"{_ANDROID_NS}readPermission") or general,
            element.get(f"{_ANDROID_NS}writePermission") or general,
        ]
    return all(permission and _is_barrier(permission, declared_levels) for permission in required)


def _is_barrier(permission: str, declared_levels: dict[str, str | None]) -> bool:
    """True unless the permission is one Android grants to any app that asks.

    A permission that neither the app nor Android defines belongs to some other
    app. Its level can't be known from here, so it gets the benefit of the doubt.
    """

    if permission in declared_levels:
        return not _is_normal_level(declared_levels[permission])
    platform_level = _platform_protection_levels().get(permission)
    return platform_level is None or not _is_normal_level(platform_level)


def _declared_protection_levels(manifest: Any) -> dict[str, str | None]:
    """Return the protection level of each permission the app itself defines."""

    return {
        element.get(f"{_ANDROID_NS}name", "?"): element.get(f"{_ANDROID_NS}protectionLevel")
        for element in manifest.iter("permission")
    }


@cache
def _platform_protection_levels() -> dict[str, str]:
    """Return the protection level of each permission Android defines."""

    from androguard.core.api_specific_resources import load_permissions  # lazy, as above

    permissions = load_permissions(_PLATFORM_PERMISSIONS_SDK)
    return {name: details["protectionLevel"] for name, details in permissions.items()}


def _is_normal_level(level: str | None) -> bool:
    """True if a protection level means "granted to any app". That is also the default.

    A compiled manifest stores the level as a number ("0x2"), a source one as
    words ("signature|privileged").
    """

    if level is None:
        return True
    try:
        return int(level, 0) & _PROTECTION_BASE_MASK == 0
    except ValueError:
        return level.split("|", 1)[0] == _PROTECTION_NORMAL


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
