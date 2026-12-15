"""Safe diagnostic vocabulary, separate from execution evidence."""

import re
from dataclasses import dataclass
from typing import Literal

from ip_geofeed.domain.execution import ReportStage

type ReportSeverity = Literal["info", "warning", "failure", "incomplete", "superseded"]
type ReportOutcome = Literal["pass", "warning", "failure", "incomplete", "superseded"]

SEVERITY: dict[ReportOutcome | ReportSeverity, int] = {
    "info": 0,
    "pass": 0,
    "warning": 1,
    "failure": 2,
    "incomplete": 3,
    "superseded": 4,
}
RPKI_EVIDENCE_MISSING = "rpki-evidence-missing"
RPKI_FINDING_CONTRADICTION = "rpki-finding-contradiction"
FINDING_LIMIT = "finding-limit"
SIZE_LIMIT = "report-size-limit"
EMPTY_BGP = "no-observed-origin-routes"
NO_MANAGED = "no-managed-publications"
OWNED_UNDISCOVERABLE = "owned-reference-undiscoverable"
CANDIDATE_DELEGATION_CONFLICT = "candidate-delegation-conflict"
CANDIDATE_SCOPE_LIMIT = "candidate-scope-limit"
CODE = re.compile(r"[a-z][a-z0-9-]{0,62}")


@dataclass(frozen=True, slots=True)
class Finding:
    """An immutable public finding with an optional canonical prefix."""

    stage: ReportStage
    severity: ReportSeverity
    code: str
    prefix: str | None = None

    def document(self) -> dict[str, str]:
        finding = {"stage": self.stage, "severity": self.severity, "code": self.code}
        if self.prefix is not None:
            finding["prefix"] = self.prefix
        return finding
