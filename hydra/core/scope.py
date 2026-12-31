"""The scope gate — Hydra's safety boundary.

No attack may run against a target that this module has not approved. The rule
is deliberately strict: loopback targets are always allowed (they can only be
software on your own machine), and any other target must be listed explicitly
in the scope allow-list. Anything else is refused, loudly, before any attack.

The same rule applies to every single request a run sends, not only to the
starting address: see `check_url` and `hydra/core/http_client.py`.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import yaml

from hydra.core.models import Target, TargetKind

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


class ScopeError(Exception):
    """Raised when a target is not authorized. Hydra must stop when this is raised."""


def load_allow_list(scope_file: str) -> list[str]:
    """Read the authorized target URLs from the scope YAML file.

    Returns an empty list if the file has no `allow:` section.
    """

    path = Path(scope_file)
    if not path.exists():
        raise ScopeError(f"scope file not found: {scope_file}")

    data = yaml.safe_load(path.read_text()) or {}
    allow = data.get("allow", [])
    if not isinstance(allow, list):
        raise ScopeError("scope file 'allow' must be a list of target URLs")
    return [str(entry) for entry in allow]


def _host_of(url: str) -> str:
    """Return the lowercase hostname of a URL, or '' if it has none or is invalid.

    Parsed by httpx, the library that sends the requests, so the host we
    approve is always the host we would connect to.
    """

    try:
        return httpx.URL(url).host.lower()
    except httpx.InvalidURL:
        return ""


def is_loopback(url: str) -> bool:
    """True if the URL points at the local machine (loopback)."""

    return _host_of(url) in _LOOPBACK_HOSTS


def check_target(target: Target, allow_list: list[str]) -> None:
    """Approve a target or raise ScopeError.

    WEB targets are approved if they are loopback or their host matches an entry
    in the allow-list. APK and SOURCE targets are local files and are approved
    once the file exists.
    """

    if target.kind is TargetKind.WEB:
        check_url(target.location, allow_list)
        return

    _check_file_target(target.location)


def check_url(url: str, allow_list: list[str]) -> None:
    """Approve a URL by loopback or allow-list host match, or raise ScopeError."""

    if is_loopback(url):
        return

    host = _host_of(url)
    allowed_hosts = {_host_of(entry) for entry in allow_list}
    if host and host in allowed_hosts:
        return

    raise ScopeError(
        f"'{url}' is not authorized. Add it to the scope allow-list, or use a loopback target."
    )


def _check_file_target(location: str) -> None:
    """Approve a local file target once the file actually exists."""

    if not Path(location).exists():
        raise ScopeError(f"target file not found: {location}")
