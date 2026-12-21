"""Canned model responses for the free, offline demo run.

These let the whole pipeline and both UIs run without an API key. Each key is a
keyword matched against the prompt; the value is the structured response the
matching head expects. The checks target the bundled vulnerable demo app, so a
local offline run produces real, reproducible findings.
"""

from __future__ import annotations

from typing import Any

DEMO_SCRIPTS: dict[str, dict[str, Any]] = {
    "access control": {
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
    "injection": {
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
    "data exposure": {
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
    "secrets": {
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
    "business logic": {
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
}
