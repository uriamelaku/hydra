"""Tests for the scope gate — the safety boundary, so it gets the most care."""

from __future__ import annotations

import pytest

from hydra.core.models import Target, TargetKind
from hydra.core.scope import ScopeError, check_target, is_loopback


def _web(location: str) -> Target:
    return Target(kind=TargetKind.WEB, location=location)


def test_loopback_hosts_are_recognized() -> None:
    assert is_loopback("http://localhost:3000")
    assert is_loopback("http://127.0.0.1:8080")
    assert not is_loopback("http://example.com")


def test_loopback_target_is_allowed_without_allow_list() -> None:
    check_target(_web("http://localhost:3000"), allow_list=[])


def test_unauthorized_remote_target_is_refused() -> None:
    with pytest.raises(ScopeError):
        check_target(_web("http://example.com"), allow_list=[])


def test_remote_target_in_allow_list_is_allowed() -> None:
    check_target(_web("http://staging.example.com/app"), allow_list=["http://staging.example.com"])


def test_file_target_must_exist(tmp_path) -> None:
    missing = tmp_path / "nope.apk"
    with pytest.raises(ScopeError):
        check_target(Target(kind=TargetKind.APK, location=str(missing)), allow_list=[])

    present = tmp_path / "app.apk"
    present.write_bytes(b"")
    check_target(Target(kind=TargetKind.APK, location=str(present)), allow_list=[])


def test_host_hidden_behind_userinfo_is_refused() -> None:
    """'localhost' here is a username; the real host is example.com."""

    with pytest.raises(ScopeError):
        check_target(_web("http://localhost:3000@example.com/"), allow_list=[])


def test_invalid_url_is_refused() -> None:
    with pytest.raises(ScopeError):
        check_target(_web("http://localhost:not-a-port/"), allow_list=[])
