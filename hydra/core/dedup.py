"""Deduplicate findings that repeat the same proof from the same head.

A finding's identity is its vulnerability class (the head) plus its proof (the
Check), not the proof alone. One head sometimes proposes the same check twice,
and those are the same finding said twice — dropped here. But two *different*
heads flagging one endpoint are two distinct claims about it (a config file is
both "broken access control" and "sensitive data exposure"), and they merely
share a reproduction request; collapsing them across heads would silently
discard the specialist's finding in favour of whichever head happened to run
first, losing both a report lens and its correct attribution. So dedup keys on
(head, check), which still removes a head's own repeats without erasing another
head's take on the same endpoint.
"""

from __future__ import annotations

from hydra.core.models import Check, Finding


def dedupe_by_check(findings: list[Finding]) -> list[Finding]:
    """Return findings with per-head duplicate (identical) checks removed.

    A finding with no check has nothing to compare, so every one of those is
    kept — the verifier will drop it anyway for lacking a reproducible proof.
    """

    # Checks carry dict fields (headers, json_body) and so are not hashable;
    # membership is by value equality against a list, not a set lookup.
    seen: list[tuple[str, Check]] = []
    deduped: list[Finding] = []
    for finding in findings:
        if finding.check is None:
            deduped.append(finding)
            continue
        key = (finding.head, finding.check)
        if key in seen:
            continue
        seen.append(key)
        deduped.append(finding)
    return deduped
