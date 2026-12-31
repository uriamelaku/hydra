"""Tests for the shared secret-masking helper.

Fake keys are assembled from a prefix and a body, so that no complete
key-shaped string is ever committed to the repository.
"""

from __future__ import annotations

import time

import pytest

from hydra.recon.redact import REDACTED, redact

_BODY = "Q7w9E2r4T6y8U1i3O5p7"
_HEX_BODY = "0123456789abcdef" * 2


@pytest.mark.parametrize(
    "prefix",
    [
        *("sk_live_", "sk_test_", "rk_live_", "whsec_"),
        *("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-"),
        *("AKIA", "ASIA", "xoxb-", "xoxp-", "xoxa-", "xapp-"),
        *("sk-", "sk-ant-", "sk-proj-", "AIza", "GOCSPX-", "ya29.", "SG.", "eyJ"),
        *("npm_", "pypi-", "hf_", "shpat_", "dop_v1_", "sb_secret_"),
        "hooks.slack.com/services/",
        "discord.com/api/webhooks/",
    ],
)
def test_known_key_types_are_masked_but_keep_their_prefix(prefix: str) -> None:
    masked = redact(f"before {prefix}{_BODY} after")

    assert masked == f"before {prefix}{REDACTED} after"


@pytest.mark.parametrize("prefix", ["key-", "SK", "dapi"])
def test_hexadecimal_key_types_are_masked(prefix: str) -> None:
    assert redact(f"[{prefix}{_HEX_BODY}]") == f"[{prefix}{REDACTED}]"


def test_every_part_of_a_dotted_token_is_masked() -> None:
    masked = redact("eyJ" + ".".join(["headerheader", "payloadpayload", "signaturesignature"]))

    assert masked == f"eyJ{REDACTED}"


@pytest.mark.parametrize(
    "url",
    [
        "postgres://admin:hunter2@db.internal:5432/app",
        "mongodb+srv://admin:hunter2@cluster.example/app",
        "redis://:hunter2@cache:6379",
        "mysql://admin:p@ss:hunter2@db/app",
        r"postgres:\/\/admin:hunter2@db\/app",
    ],
)
def test_passwords_inside_urls_are_masked(url: str) -> None:
    masked = redact(f'{{"DATABASE_URL": "{url}"}}')

    assert "hunter2" not in masked
    assert "p@ss" not in masked
    assert "DATABASE_URL" in masked


def test_a_url_without_a_password_is_left_alone() -> None:
    text = 'fetch("http://localhost:3000/api/users"); mail("me@demo.example")'

    assert redact(text) == text


@pytest.mark.parametrize(
    "text",
    [
        '{"password": "hunter2"}',
        r'{"password": "a\"hunter2"}',
        r'"api_key": "a"api_key": "b\"api_key": "hunter2"api_key": "',
        r"{\"password\":\"hunter2\"}",
        "{&quot;password&quot;: &quot;hunter2&quot;}",
        "{'password': 'hunter2'}",
        'const dbPassword = "hunter2";',
        "config={apiKey:`hunter2`}",
        'if (password === "hunter2") {}',
        '<div data-access-token="hunter2">',
        '{"api_keys": ["other", "hunter2"]}',
        "DEBUG=1\nDB_PASSWORD=hunter2\nPORT=1",
        "export AWS_SECRET_ACCESS_KEY=hunter2",
        "db:\n  password: hunter2\n",
        "/download?access_token=hunter2&page=1",
        "Server=db;User=sa;Password=hunter2;",
        "<password>hunter2</password>",
        '{"password": "hunter2',
        "Authorization: Bearer hunter2",
        "curl -H Authorization -H 'Bearer hunter2hunter2hunter2'",
        "-----BEGIN RSA PRIVATE KEY-----\nhunter2\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nhunter2",
    ],
)
def test_values_marked_as_secret_are_masked_in_every_notation(text: str) -> None:
    masked = redact(text)

    assert "hunter2" not in masked
    assert REDACTED in masked


def test_a_numeric_secret_is_masked() -> None:
    assert "12345678" not in redact('{"password": 12345678}')


def test_ordinary_text_is_left_alone() -> None:
    text = (
        '{"DEBUG": true, "token_required": true, "name": "Dana"}\n'
        "task-management-for-everyone class=sk-spinner\n"
        "password_required: true\n"
        "Basic authentication is required"
    )

    assert redact(text) == text


def test_masking_twice_changes_nothing() -> None:
    once = redact(f'api_key = "sk_live_{_BODY}"\npassword: hunter2\nredis://:hunter2@cache')

    assert redact(once) == once


@pytest.mark.parametrize("unit", ["token", "eyJ", "://a:b", '"token', "sk-", "password=", "<", "A"])
def test_masking_stays_fast_on_hostile_input(unit: str) -> None:
    started = time.perf_counter()
    redact(unit * (200_000 // len(unit)))

    assert time.perf_counter() - started < 5
