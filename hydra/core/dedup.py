"""Deduplicate findings that share the same reproducible proof.

Different heads sometimes flag the same real issue in different words — the
proof (the Check) is what actually identifies a unique, verifiable claim, so
two findings with an identical check are the same finding said twice. Keep
the first occurrence and drop the rest, before spending verification effort
on something already covered.
"""

from __future__ import annotations

from hydra.core.models import Finding


def dedupe_by_check(findings: list[Finding]) -> list[Finding]:
    """Return findings with duplicate (identical) checks removed.

    A finding with no check has nothing to compare, so every one of those is
    kept — the verifier will drop it anyway for lacking a reproducible proof.
    """

    seen_checks: list[object] = []
    deduped: list[Finding] = []
    for finding in findings:
        if finding.check is None:
            deduped.append(finding)
            continue
        if finding.check in seen_checks:
            continue
        seen_checks.append(finding.check)
        deduped.append(finding)
    return deduped
