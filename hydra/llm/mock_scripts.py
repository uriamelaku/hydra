"""Canned model responses for the free, offline demo run.

These let the whole pipeline and both UIs run without an API key. Each key is a
distinctive phrase matched against the prompt; the value is the structured
response the matching step expects. The keys are chosen so they appear only in
their intended prompt (never in a finding title), so matching is unambiguous.
The checks target the bundled vulnerable demo app, so an offline run produces
real, reproducible findings.
"""

from __future__ import annotations

from typing import Any

DEMO_SCRIPTS: dict[str, dict[str, Any]] = {
    "broken access control issues": {
        "findings": [
            {
                "title": "Broken access control on user data endpoint",
                "severity": "high",
                "evidence": "GET /api/users/2 returns another user's profile with no auth.",
                "proof": "Request /api/users/2 and read the body.",
                "recommendation": "Enforce an ownership check on every object-level request.",
                "standard": "OWASP A01:2021 Broken Access Control",
                "check": {
                    "method": "GET",
                    "path": "/api/users/2",
                    "expect_status": 200,
                    "expect_contains": "user2@demo",
                },
            }
        ]
    },
    "command injection issues": {
        "findings": [
            {
                "title": "SQL injection in search endpoint",
                "severity": "critical",
                "evidence": "A single quote in /api/search?q= triggers a raw SQL error.",
                "proof": "Request /api/search?q=' and observe the SQL error in the body.",
                "recommendation": "Use parameterized queries; never build SQL from input.",
                "standard": "OWASP A03:2021 Injection",
                "check": {
                    "method": "GET",
                    "path": "/api/search?q='",
                    "expect_status": 200,
                    "expect_contains": "SQL syntax",
                },
            }
        ]
    },
    "data exposure issues": {
        "findings": [
            {
                "title": "Publicly readable configuration file",
                "severity": "high",
                "evidence": "GET /config.json returns application secrets.",
                "proof": "Request /config.json and read SECRET_KEY from the body.",
                "recommendation": "Never serve config files; keep secrets server-side only.",
                "standard": "OWASP A05:2021 Security Misconfiguration",
                "check": {
                    "method": "GET",
                    "path": "/config.json",
                    "expect_status": 200,
                    "expect_contains": "SECRET_KEY",
                },
            }
        ]
    },
    "credential leak issues": {
        "findings": [
            {
                "title": "API key hardcoded in client JavaScript",
                "severity": "high",
                "evidence": "GET /static/app.js ships a live-looking API key to every client.",
                "proof": "Request /static/app.js and read the sk_live_ key from the source.",
                "recommendation": "Move the key server-side; rotate the exposed one.",
                "standard": "OWASP A07:2021 Identification and Authentication Failures",
                "check": {
                    "method": "GET",
                    "path": "/static/app.js",
                    "expect_status": 200,
                    "expect_contains": "sk_live_",
                },
            }
        ]
    },
    "business logic flaw issues": {
        "findings": [
            {
                "title": "Negative-amount transfer is accepted",
                "severity": "critical",
                "evidence": "POST /api/transfer?amount=-100 is accepted, reversing fund flow.",
                "proof": "Send a transfer with a negative amount and see it accepted.",
                "recommendation": "Validate that amounts are positive and within limits.",
                "standard": "OWASP A04:2021 Insecure Design",
                "check": {
                    "method": "POST",
                    "path": "/api/transfer?amount=-100",
                    "expect_status": 200,
                    "expect_contains": "accepted",
                },
            }
        ]
    },
    "csrf issues": {
        "findings": [
            {
                "title": "Account email change accepted with no CSRF protection",
                "severity": "medium",
                "evidence": (
                    "POST /api/account/email changes the account email with no "
                    "anti-CSRF token and no SameSite cookie check."
                ),
                "proof": "POST /api/account/email with a new email and see it accepted.",
                "recommendation": "Require a per-session CSRF token on state-changing requests.",
                "standard": "OWASP A01:2021 Broken Access Control",
                "check": {
                    "method": "POST",
                    "path": "/api/account/email",
                    "expect_status": 200,
                    "expect_contains": "email updated",
                },
            }
        ]
    },
    "attack chains": {
        "chains": [
            {
                "narrative": (
                    "The API key exposed in client JavaScript authenticates to the API; "
                    "broken access control then exposes other users' records, and the "
                    "public config file reveals the database secret."
                ),
                "finding_ids": ["secrets-1", "auth-1", "data_exposure-1"],
            }
        ]
    },
}
