"""Mask secrets in text a target served, before a model provider can see it.

This is the one shared masking helper. It keeps a short public marker (a key's
well-known prefix, or the name of the field) so a head can still prove that a
secret is exposed, and removes the secret itself. When unsure it masks: losing
some harmless text is cheap, leaking a credential is not.
"""

from __future__ import annotations

import re

REDACTED = "<redacted>"

_KEY_BODY = r"[A-Za-z0-9_\-]"

# Prefixes distinctive enough that whatever follows them is a credential.
_DISTINCTIVE_PREFIXES = (
    r"sk_live_|sk_test_|rk_live_|rk_test_|whsec_|"  # Stripe
    r"gh[pousr]_|github_pat_|glpat-|glrt-|"  # GitHub, GitLab
    r"AKIA|xox[abeoprs]-|xapp-|"  # AWS, Slack
    r"sk-ant-|sk-proj-|GOCSPX-|sb_secret_|"  # Anthropic, OpenAI, Google, Supabase
    r"shpat_|shpss_|shpca_|shppa_|dop_v1_|sq0atp-|sq0csp-"  # Shopify, DigitalOcean, Square
)

# Prefixes that also occur in ordinary text, so a long enough body is required.
_SHORT_PREFIXES = r"sk-|ASIA|AIza|npm_|pypi-|hf_|gsk_|xai-|r8_|sbp_|lin_api_|figd_|:AA"

# Prefixes whose token contains dots: JWTs, Google OAuth and SendGrid.
_DOTTED_PREFIXES = r"eyJ|ya29\.|SG\."

# Prefixes followed by exactly 32 hexadecimal digits: Mailgun, Twilio, Databricks.
_HEX_PREFIXES = r"key-|SK|dapi"

# Webhook URLs are credentials in themselves: anyone holding one can post to it.
_WEBHOOK_PREFIXES = r"hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/"

_TOKEN = re.compile(
    rf"({_DISTINCTIVE_PREFIXES}){_KEY_BODY}+"
    rf"|(?<![A-Za-z0-9])({_SHORT_PREFIXES}){_KEY_BODY}{{16,}}"
    rf"|({_DOTTED_PREFIXES})[A-Za-z0-9_.\-]{{16,}}"
    rf"|(?<![A-Za-z0-9])({_HEX_PREFIXES})[0-9a-f]{{32}}"
    rf"|({_WEBHOOK_PREFIXES})[A-Za-z0-9_/\-]+"
)

# A whole key block, or everything after its header when the end is missing.
_PRIVATE_KEY = re.compile(
    r"(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----).*?(-----END [^-]{0,60}-----|\Z)",
    re.DOTALL,
)

# scheme://user:password@host. Runs to the last "@", since passwords may contain one.
_URL_PASSWORD = re.compile(r'(:(?:\\?/){2}[^\s:/@"]*:)[^\s"]{1,1000}@')

_AUTH_HEADER = re.compile(r"\b(bearer|basic)(\s+)[A-Za-z0-9_.~+/=\-]{16,}", re.IGNORECASE)

# Words that mark the value they name as secret.
_SECRET_NAME = (
    r"(?:secret|password|passwd|passphrase|pwd|token|credential|authorization|"
    r"(?:api|private|access|account|signing|encryption)[_-]?key|"
    r"connection[_-]?string|session[_-]?id)"
)
_NAME_PART = r"[\w.\-]{0,64}"

# A quote as it may appear in served text: plain, backslash-escaped or HTML-escaped.
_QUOTE = r"(?:\\*[\"'`]|&quot;|&apos;|&#34;|&#39;)"

# "any name containing secret": "value", up to the first quote. It runs before the
# pattern below, which malformed text can throw out of step. Trailing backslashes
# stay, so that pattern still sees an escaped quote and masks the rest of the value.
_JSON_VALUE_TO_FIRST_QUOTE = re.compile(
    rf'("(?=[^"]*{_SECRET_NAME})[^"]*"\s*:\s*")(?P<value>[^"]*[^"\\])(?P<end>\\*")',
    re.IGNORECASE,
)

# The same, up to the real end of the value. An escaped quote does not end the value,
# and a value with no closing quote is masked to the end of the text.
_JSON_VALUE = re.compile(
    rf'("(?=[^"]*{_SECRET_NAME})[^"]*"\s*:\s*")(?P<value>(?:\\.|[^"])+)',
    re.IGNORECASE | re.DOTALL,
)

# password = 'value', apiKey: `value`, \"token\":\"value\", data-token="value".
_QUOTED_VALUE = re.compile(
    rf"({_SECRET_NAME}{_NAME_PART}{_QUOTE}?\]?\s*(?:=>|[!:=]{{1,3}})\s*(?P<quote>{_QUOTE}))"
    r"(?P<value>(?:(?!(?P=quote))(?:\\.|.))+)",
    re.IGNORECASE | re.DOTALL,
)

# "api_keys": ["value", "value"]
_LIST_VALUE = re.compile(
    rf"({_SECRET_NAME}{_NAME_PART}{_QUOTE}?\s*[:=]\s*\[\s*)(?P<value>{_QUOTE}[^\]]+)",
    re.IGNORECASE,
)

# "pin_token": 12345678
_NUMERIC_VALUE = re.compile(
    rf"({_SECRET_NAME}{_NAME_PART}{_QUOTE}\s*:\s*)(?P<value>\d{{4,}})", re.IGNORECASE
)

# DB_PASSWORD=value or db_password: value, alone on a line as in .env and YAML files.
_LINE_VALUE = re.compile(
    rf"^([^\S\n]*(?:export\s+|-\s+)?{_NAME_PART}{_SECRET_NAME}{_NAME_PART}[^\S\n]*[:=][^\S\n]*)"
    r"(?!(?:true|false|null|none)\b)(?P<value>[^\s\"'`].*)$",
    re.IGNORECASE | re.MULTILINE,
)

# ?access_token=value inside a URL.
_QUERY_VALUE = re.compile(
    rf"([?&]{_NAME_PART}{_SECRET_NAME}{_NAME_PART}=)(?P<value>[^&#\s\"'`<>]+)", re.IGNORECASE
)

# Server=db;Password=value; as in database and cloud connection strings.
_CONNECTION_STRING_VALUE = re.compile(
    r"(;\s*(?:password|pwd|accountkey|sharedaccesskey)\s*=\s*)(?P<value>[^;\s\"'`]+)",
    re.IGNORECASE,
)

# <password>value</password>
_XML_VALUE = re.compile(
    rf"(<{_NAME_PART}{_SECRET_NAME}{_NAME_PART}>)(?P<value>[^<]+)", re.IGNORECASE
)

_NAMED_VALUES = (
    _JSON_VALUE_TO_FIRST_QUOTE,
    _JSON_VALUE,
    _QUOTED_VALUE,
    _LIST_VALUE,
    _NUMERIC_VALUE,
    _LINE_VALUE,
    _QUERY_VALUE,
    _CONNECTION_STRING_VALUE,
    _XML_VALUE,
)

_ALL_PREFIXES = "|".join(
    (_DISTINCTIVE_PREFIXES, _SHORT_PREFIXES, _DOTTED_PREFIXES, _HEX_PREFIXES, _WEBHOOK_PREFIXES)
)

# A masked key that kept its public prefix, e.g. sk_live_<redacted>.
MASKED_TOKEN = re.compile(rf"(?:{_ALL_PREFIXES}){REDACTED}")


def redact(text: str) -> str:
    """Blank out credential-shaped substrings, keeping a recognizable marker.

    A value like ``sk_live_ABC123`` becomes ``sk_live_<redacted>`` and a
    ``"password": "hunter2"`` pair keeps its name but loses its value, so a head
    still learns a secret of that shape is present without the secret itself
    being carried any further.
    """

    masked = _PRIVATE_KEY.sub(rf"\1{REDACTED}\2", text)
    masked = _URL_PASSWORD.sub(rf"\1{REDACTED}@", masked)
    masked = _TOKEN.sub(_mask_token, masked)
    masked = _AUTH_HEADER.sub(rf"\1\2{REDACTED}", masked)
    for pattern in _NAMED_VALUES:
        masked = pattern.sub(_mask_named_value, masked)
    return masked


def _mask_token(match: re.Match[str]) -> str:
    """Keep only the public prefix of a recognized key."""

    prefix = next(group for group in match.groups() if group is not None)
    return prefix + REDACTED


def _mask_named_value(match: re.Match[str]) -> str:
    """Keep the name and drop the value, unless only a masked key is left in it."""

    if MASKED_TOKEN.fullmatch(match["value"]):
        return match[0]
    return match[1] + REDACTED + match.groupdict().get("end", "")
