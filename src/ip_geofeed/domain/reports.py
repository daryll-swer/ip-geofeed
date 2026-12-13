"""Stable, public-safe findings shared by audit, publication and issue rendering."""

import json
import re
from dataclasses import dataclass, field
from typing import Literal, TypedDict

from ip_geofeed.domain.networks import Network, public_ip

type ReportMode = Literal["audit", "publication"]
type ReportStage = Literal["input", "bgp", "rpki", "authority", "feeds", "currency", "publication"]
type ReportSeverity = Literal["info", "warning", "failure", "incomplete", "superseded"]
type ReportOutcome = Literal["pass", "warning", "failure", "incomplete", "superseded"]
type StageStatus = ReportOutcome | Literal["unevaluated"]

STAGES: dict[ReportMode, tuple[ReportStage, ...]] = {
    "audit": ("input", "bgp", "rpki", "authority", "feeds"),
    "publication": ("input", "currency", "authority", "publication"),
}
SEVERITY: dict[StageStatus | ReportSeverity, int] = {
    "unevaluated": -1,
    "info": 0,
    "pass": 0,
    "warning": 1,
    "failure": 2,
    "incomplete": 3,
    "superseded": 4,
}
MAX_FINDINGS = 100
MAX_REPORT_CHARS = 32768
RPKI_EVIDENCE_MISSING = "rpki-evidence-missing"
CODE = re.compile(r"[a-z][a-z0-9-]{0,62}")
SHA = re.compile(r"[0-9a-f]{40}")
_FINDING_LIMIT = "finding-limit"
_SIZE_LIMIT = "report-size-limit"


def stage_outcome(stages: dict[ReportStage, StageStatus]) -> ReportOutcome:
    """Report the highest finding, or incomplete when a stage still lacks evidence."""
    maximum = max(stages.values(), key=SEVERITY.__getitem__)
    if maximum != "pass" and maximum != "unevaluated":
        return maximum
    return "incomplete" if "unevaluated" in stages.values() else "pass"


@dataclass(frozen=True, slots=True)
class Finding:
    """An immutable public finding with an optional canonical prefix."""

    stage: ReportStage
    severity: ReportSeverity
    code: str
    prefix: str | None = None

    def document(self) -> dict[str, str]:
        """Return a detached version 1 finding dictionary."""
        finding = {"stage": self.stage, "severity": self.severity, "code": self.code}
        if self.prefix is not None:
            finding["prefix"] = self.prefix
        return finding


class _Document(TypedDict):
    version: int
    mode: ReportMode
    revision: str | None
    outcome: ReportOutcome
    stages: dict[ReportStage, StageStatus]
    findings: list[dict[str, str]]
    observations: dict[str, int | str]


def _eviction_index(findings: list[Finding]) -> int:
    # Keep one decisive finding per stage, rather than letting a flood of
    # incomplete checks erase every failure already proved for that stage.
    representatives: dict[tuple[ReportStage, ReportSeverity], int] = {}
    for i, finding in enumerate(findings):
        if finding.severity in {"failure", "superseded"}:
            representatives.setdefault((finding.stage, finding.severity), i)
    protected = set(representatives.values())
    return min(
        range(len(findings)),
        key=lambda i: (
            findings[i].code in {_SIZE_LIMIT, RPKI_EVIDENCE_MISSING} or i in protected,
            SEVERITY[findings[i].severity],
            -i,
        ),
    )


def _trim(findings: list[Finding], lost: set[ReportStage]) -> None:
    # Reserve one slot per affected stage, even when reserving it loses another finding.
    while len(findings) + len(lost) > MAX_FINDINGS:
        removed = findings.pop(_eviction_index(findings))
        if removed.severity != "info":
            lost.add(removed.stage)


def _compact(document: _Document) -> str:
    return json.dumps(document, ensure_ascii=True, separators=(",", ":"))


def _observations_fit_preflight(observations: dict[str, int | str]) -> bool:
    # Reject obviously oversized metadata before JSON can expand it. The final
    # encoded length still decides because escaping adds characters.
    remaining = MAX_REPORT_CHARS - len(observations)
    for key, value in observations.items():
        remaining -= len(key)
        if isinstance(value, str):
            remaining -= len(value)
        elif value.bit_length() > 1024:
            return False  # Observation counts are small; never format unbounded integers.
        if remaining < 0:
            return False
    return remaining >= 0


@dataclass
class Report:
    """Accumulate bounded findings without exposing non-public prefixes."""

    mode: ReportMode
    revision: str | None = None
    observations: dict[str, int | str] = field(default_factory=dict)
    _stages: dict[ReportStage, StageStatus] = field(init=False)
    _findings: dict[ReportStage, list[Finding]] = field(init=False)
    _lost: set[ReportStage] = field(default_factory=set, init=False)

    def __post_init__(self) -> None:
        if self.revision is not None and not SHA.fullmatch(self.revision):
            raise ValueError("invalid report revision")
        self._stages = dict.fromkeys(STAGES[self.mode], "unevaluated")
        self._findings = {stage: [] for stage in self._stages}

    def done(self, stage: ReportStage) -> None:
        """Mark a stage complete without clearing its findings."""
        if self._stages[stage] == "unevaluated":
            self._stages[stage] = "pass"

    def reset_authority(self) -> None:
        """Replace the authority snapshot without clearing other stages' evidence."""
        if self._stages["authority"] == "superseded":
            return
        self._stages["authority"] = "unevaluated"
        self._findings["authority"].clear()
        self._lost.discard("authority")

    def add(
        self, stage: ReportStage, severity: ReportSeverity, code: str, prefix: Network | None = None
    ) -> None:
        """Record a classified finding, redacting non-public prefixes."""
        if not CODE.fullmatch(code) or code in {_FINDING_LIMIT, _SIZE_LIMIT, RPKI_EVIDENCE_MISSING}:
            raise ValueError("invalid diagnostic code")
        if severity not in {"info", "warning", "failure", "incomplete", "superseded"}:
            raise ValueError("invalid finding severity")
        rank, current = SEVERITY[severity], SEVERITY[self._stages[stage]]
        if severity != "info" and rank > current:
            self._stages[stage] = severity
        safe_prefix = None
        if (
            prefix is not None
            and public_ip(str(prefix.network_address))
            and public_ip(str(prefix.broadcast_address))
        ):
            safe_prefix = str(prefix)
        finding = Finding(stage, severity, code, safe_prefix)
        rows = self._findings[stage]
        if finding not in rows:
            rows.append(finding)
            if len(rows) > MAX_FINDINGS and rows.pop(_eviction_index(rows)).severity != "info":
                self._lost.add(stage)

    def _missing_rpki(self) -> bool:
        prefixes = self.observations.get("prefixes")
        return (
            self.mode == "audit"
            and self._stages["rpki"] == "unevaluated"
            and type(prefixes) is int
            and prefixes > 0
        )

    def _bounded(self) -> tuple[list[Finding], set[ReportStage]]:
        # Keep each stage's evidence independent of the combined wire limit so
        # authority refresh cannot permanently evict evidence from other stages.
        findings = [finding for rows in self._findings.values() for finding in rows]
        # Positive BGP observations require RPKI evidence. Record the gap in
        # the snapshot without changing the producer's actual stage progress.
        if self._missing_rpki():
            findings.append(Finding("rpki", "incomplete", RPKI_EVIDENCE_MISSING))
        lost = self._lost.copy()
        _trim(findings, lost)
        return findings, lost

    def _states(self, lost: set[ReportStage]) -> dict[ReportStage, StageStatus]:
        stages = self._stages.copy()
        if self._missing_rpki():
            stages["rpki"] = "incomplete"
        for stage in lost:
            if stages[stage] != "superseded":
                stages[stage] = "incomplete"
        return stages

    def _document(
        self,
        findings: list[Finding],
        lost: set[ReportStage],
        observations: dict[str, int | str],
        size_stage: ReportStage | None = None,
    ) -> _Document:
        stages = self._states(lost | {size_stage} if size_stage is not None else lost)
        markers = [
            Finding(stage, "incomplete", _FINDING_LIMIT) for stage in stages if stage in lost
        ]
        return {
            "version": 1,
            "mode": self.mode,
            "revision": self.revision,
            "outcome": stage_outcome(stages),
            "stages": stages,
            "findings": [finding.document() for finding in (*findings, *markers)],
            "observations": observations,
        }

    def _finalise(self) -> tuple[_Document, str | None]:
        findings, lost = self._bounded()
        if not self.observations:
            return self._document(findings, lost, {}), None
        if _observations_fit_preflight(self.observations):
            document = self._document(findings, lost, self.observations.copy())
            raw = _compact(document)
            if len(raw) <= MAX_REPORT_CHARS:
                return document, raw

        # Fixed report fields and 100 bounded finding rows fit without observations.
        # Retain actionable evidence and surface the loss instead of emitting oversized JSON.
        stage: ReportStage = "input"
        if self._stages[stage] in {"pass", "warning"}:
            stage = "bgp" if self.mode == "audit" else "publication"
        findings.append(Finding(stage, "incomplete", _SIZE_LIMIT))
        _trim(findings, lost)
        return self._document(findings, lost, {}, size_stage=stage), None

    @property
    def stages(self) -> dict[ReportStage, StageStatus]:
        """Return a detached snapshot of the final stage states."""
        if self.observations:
            return self._finalise()[0]["stages"]
        return self._states(self._bounded()[1])

    @property
    def findings(self) -> tuple[dict[str, str], ...]:
        """Return detached, bounded finding dictionaries."""
        return tuple(self._finalise()[0]["findings"])

    @property
    def outcome(self) -> ReportOutcome:
        """Return the overall outcome across the report's stages."""
        return stage_outcome(self.stages)

    def document(self) -> dict[str, object]:
        """Return the versioned JSON report fields."""
        return dict(self._finalise()[0])

    def serialise(self) -> str:
        """Return the final compact ASCII JSON report, without a trailing newline."""
        document, encoded = self._finalise()
        raw = encoded if encoded is not None else _compact(document)
        if len(raw) > MAX_REPORT_CHARS:
            raise ValueError("report size invariant violated")
        return raw
