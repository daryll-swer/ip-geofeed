"""Bound public diagnostics without evicting decisive representatives."""

from ip_geofeed.domain.findings import (
    EMPTY_BGP,
    FINDING_LIMIT,
    NO_MANAGED,
    OWNED_UNDISCOVERABLE,
    RPKI_EVIDENCE_MISSING,
    RPKI_FINDING_CONTRADICTION,
    SEVERITY,
    SIZE_LIMIT,
    Finding,
)

MAX_FINDINGS = 100
RECEIPTS_UNAVAILABLE = "receipt-evidence-unavailable"
REFERENCE_COLLISION = "managed-and-delegated-reference-collision"
PREREQUISITES = frozenset(
    {
        EMPTY_BGP,
        FINDING_LIMIT,
        NO_MANAGED,
        RECEIPTS_UNAVAILABLE,
        REFERENCE_COLLISION,
        RPKI_EVIDENCE_MISSING,
        RPKI_FINDING_CONTRADICTION,
        SIZE_LIMIT,
    }
)


def discard_optional(findings: list[Finding]) -> Finding | None:
    """Remove one optional row, retaining prerequisites and stage/severity proof."""
    seen: set[tuple[str, str]] = set()
    prerequisites: set[tuple[str, str]] = set()
    candidates: list[tuple[bool, int, int]] = []
    for i, finding in enumerate(findings):
        kind = (finding.stage, finding.severity)
        representative = finding.severity != "info" and kind not in seen
        seen.add(kind)
        prerequisite = (finding.stage, finding.code)
        required = finding.code in PREREQUISITES and prerequisite not in prerequisites
        prerequisites.add(prerequisite)
        if not representative and not required:
            candidates.append(
                (finding.code == OWNED_UNDISCOVERABLE, SEVERITY[finding.severity], -i)
            )
    return findings.pop(-min(candidates)[2]) if candidates else None
