"""Canned model responses for the free, offline demo run.

These let the whole pipeline and both UIs run without an API key. The keys are
keywords matched against the prompt; the values are the structured responses the
heads expect. Keep these realistic — they stand in for the real model in demos.
"""

from __future__ import annotations

from typing import Any

DEMO_SCRIPTS: dict[str, dict[str, Any]] = {
    # Matches the AuthAttacker prompt.
    "access control": {
        "findings": [
            {
                "title": "Broken access control on user data endpoint",
                "severity": "high",
                "evidence": (
                    "GET /api/users/2 returns another user's profile when authenticated as user 1."
                ),
                "proof": "Authenticate as user 1, then request /api/users/2 and read the body.",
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
}
