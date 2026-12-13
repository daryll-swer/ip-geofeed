"""Logical work and bounded public findings for the live checks."""

import json
import re
from collections.abc import Collection, Hashable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal

from ip_geofeed.domain.networks import Network, public_ip
from ip_geofeed.domain.observations import OBSERVATION_FIELDS, ObservationEvidence

type ReportMode = Literal["audit", "publication"]
type ReportStage = Literal["input", "bgp", "rpki", "authority", "feeds", "currency", "publication"]
type ReportSeverity = Literal["info", "warning", "failure", "incomplete", "superseded"]
type ReportOutcome = Literal["pass", "warning", "failure", "incomplete", "superseded"]

REPORT_EXIT: dict[ReportOutcome, int] = {
    "pass": 0,
    "warning": 0,
    "failure": 1,
    "incomplete": 2,
    "superseded": 3,
}
PUBLICATION_WINDOW = 2 * 60 * 60
CURRENCY_CHECK_SECONDS = 45

STAGES: dict[ReportMode, tuple[ReportStage, ...]] = {
    "audit": ("input", "bgp", "rpki", "authority", "feeds"),
    "publication": ("input", "currency", "authority", "publication"),
}
SEVERITY: dict[ReportOutcome | ReportSeverity, int] = {
    "info": 0,
    "pass": 0,
    "warning": 1,
    "failure": 2,
    "incomplete": 3,
    "superseded": 4,
}
MAX_FINDINGS = 100
MAX_REPORT_CHARS = 32768
REPORT_VERSION = 3
MAX_CANDIDATES = 1024
MAX_SELECTIONS = 4096
RPKI_EVIDENCE_MISSING = "rpki-evidence-missing"
FINDING_LIMIT = "finding-limit"
SIZE_LIMIT = "report-size-limit"
EMPTY_BGP = "no-observed-origin-routes"
NO_MANAGED = "no-managed-publications"
OWNED_UNDISCOVERABLE = "owned-reference-undiscoverable"
CODE = re.compile(r"[a-z][a-z0-9-]{0,62}")
SHA = re.compile(r"[0-9a-f]{40}")


class StageState(StrEnum):
    """Execution states independent of the findings' verdicts."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    SKIPPED = "skipped"
    SUPERSEDED = "superseded"


class StageReason(StrEnum):
    """Closed set of reasons for non-complete execution."""

    WORK_UNKNOWN = "work-unknown"
    WORK_INCOMPLETE = "work-incomplete"
    WORK_UNFINISHED = "work-unfinished"
    WORK_ID_UNKNOWN = "work-id-unknown"
    WORK_SCOPE_MISMATCH = "work-scope-mismatch"
    INVALID_INPUT = "invalid-input"
    UNREADABLE_INPUT = "unreadable-input"
    NO_OBSERVED_ROUTES = "no-observed-routes"
    BGP_UNAVAILABLE = "bgp-unavailable"
    NO_SELECTED_URLS = "no-selected-urls"
    AUTHORITY_BLOCKED = "authority-blocked"
    NO_MANAGED_URLS = "no-managed-urls"
    STALE_REVISION = "stale-revision"


_INCOMPLETE_REASONS = {
    StageReason.WORK_UNKNOWN,
    StageReason.WORK_INCOMPLETE,
    StageReason.WORK_UNFINISHED,
    StageReason.WORK_ID_UNKNOWN,
    StageReason.WORK_SCOPE_MISMATCH,
}
_EMPTY_SCOPES = {
    StageReason.NO_OBSERVED_ROUTES,
    StageReason.NO_SELECTED_URLS,
    StageReason.NO_MANAGED_URLS,
}


@dataclass(frozen=True, slots=True)
class Work:
    """Counts of distinct logical work; None means the scope is unknown."""

    expected: int | None
    attempted: int
    evaluated: int

    def document(self) -> dict[str, int | None]:
        return {"expected": self.expected, "attempted": self.attempted, "evaluated": self.evaluated}


@dataclass(frozen=True, slots=True)
class Execution:
    """Immutable execution evidence for one stage."""

    state: StageState
    reason: StageReason | None
    work: Work

    def document(self) -> dict[str, object]:
        return {"state": self.state, "reason": self.reason, "work": self.work.document()}


@dataclass(frozen=True, slots=True)
class DiscoveryCounts:
    """Distinct URL totals from completed authority prefixes."""

    selected_urls: int
    managed_urls: int

    def document(self) -> dict[str, int]:
        return {"selected_urls": self.selected_urls, "managed_urls": self.managed_urls}


@dataclass(frozen=True, slots=True)
class RunBinding:
    """Identity attached by the trusted CI adapter, never by a report producer."""

    id: int
    attempt: int

    def __post_init__(self) -> None:
        if (
            type(self.id) is not int
            or type(self.attempt) is not int
            or min(self.id, self.attempt) < 1
        ):
            raise ValueError("invalid run binding")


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


def report_outcome(
    stages: Mapping[ReportStage, Execution], findings: Iterable[Finding]
) -> ReportOutcome:
    """Derive the report verdict without using findings as execution evidence."""
    if any(stage.state == StageState.SUPERSEDED for stage in stages.values()):
        return "superseded"
    if any(stage.state == StageState.INCOMPLETE for stage in stages.values()):
        return "incomplete"
    outcome: ReportOutcome = "pass"
    for finding in findings:
        if finding.severity != "info" and SEVERITY[finding.severity] > SEVERITY[outcome]:
            outcome = finding.severity
    return outcome


@dataclass(frozen=True, slots=True)
class ReportSnapshot:
    """Detached immutable evidence for one stdout record and exit status."""

    mode: ReportMode
    revision: str | None
    stages: tuple[tuple[ReportStage, Execution], ...]
    findings: tuple[Finding, ...]
    observations: tuple[tuple[str, int | str], ...]
    discovery: DiscoveryCounts | None

    @property
    def outcome(self) -> ReportOutcome:
        return report_outcome(dict(self.stages), self.findings)

    def document(self) -> dict[str, object]:
        """Return detached JSON fields; caller edits cannot affect this snapshot."""
        return {
            "version": REPORT_VERSION,
            "mode": self.mode,
            "revision": self.revision,
            "outcome": self.outcome,
            "stages": {stage: execution.document() for stage, execution in self.stages},
            "findings": [finding.document() for finding in self.findings],
            "observations": dict(self.observations),
            "discovery": self.discovery.document() if self.discovery is not None else None,
        }

    def serialise(self) -> str:
        raw = json.dumps(self.document(), ensure_ascii=True, separators=(",", ":"))
        if len(raw) > MAX_REPORT_CHARS:
            raise ValueError("report size invariant violated")
        return raw


@dataclass(slots=True)
class _Progress:
    ids: set[Hashable] | None = None
    attempted: set[Hashable] = field(default_factory=set)
    evaluated: set[Hashable] = field(default_factory=set)
    skipped: StageReason | None = None
    stale: bool = False
    unknown_id: bool = False
    wrong_plan: bool = False
    finished: bool = False

    def execution(self, corroborated: int | None = None) -> Execution:
        expected = len(self.ids) if self.ids is not None else corroborated
        if self.skipped is not None:
            expected = 0 if self.skipped in _EMPTY_SCOPES else None
        work = Work(expected, len(self.attempted), len(self.evaluated))
        if self.stale:
            return Execution(StageState.SUPERSEDED, StageReason.STALE_REVISION, work)
        if self.wrong_plan:
            return Execution(StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, work)
        if self.unknown_id:
            return Execution(StageState.INCOMPLETE, StageReason.WORK_ID_UNKNOWN, work)
        if self.skipped is not None:
            return Execution(StageState.SKIPPED, self.skipped, work)
        if expected is None:
            return Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, work)
        if self.ids and self.ids == self.attempted == self.evaluated:
            if self.finished:
                return Execution(StageState.COMPLETE, None, work)
            return Execution(StageState.INCOMPLETE, StageReason.WORK_UNFINISHED, work)
        if expected == 0:
            return Execution(StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, work)
        return Execution(StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, work)


def _eviction_index(findings: list[Finding]) -> int:
    # Keep decisive evidence per stage, even if incomplete findings fill the report.
    representatives: dict[tuple[ReportStage, ReportSeverity], int] = {}
    for i, finding in enumerate(findings):
        if finding.severity in {"failure", "superseded"}:
            representatives.setdefault((finding.stage, finding.severity), i)
    protected = set(representatives.values())

    def eviction_key(index: int) -> tuple[bool, int, int]:
        finding = findings[index]
        return (
            finding.code
            in {SIZE_LIMIT, RPKI_EVIDENCE_MISSING, EMPTY_BGP, NO_MANAGED, OWNED_UNDISCOVERABLE}
            or index in protected,
            SEVERITY[finding.severity],
            -index,
        )

    return min(range(len(findings)), key=eviction_key)


def _trim(findings: list[Finding], lost: set[ReportStage]) -> None:
    while len(findings) + len(lost) > MAX_FINDINGS:
        removed = findings.pop(_eviction_index(findings))
        if removed.severity != "info":
            lost.add(removed.stage)


def _observations_fit(observations: dict[str, int | str]) -> bool:
    # Bound the encoded metadata independently, including the cost of ASCII escaping.
    remaining = MAX_REPORT_CHARS - len(observations)
    for key, value in observations.items():
        remaining -= len(key)
        if isinstance(value, str):
            remaining -= len(value)
        elif value.bit_length() > 1024:
            return False
        if remaining < 0:
            return False
    return True


def _bounded_routing_fields(
    observations: dict[str, int | str],
) -> tuple[tuple[str, int | str], ...]:
    # An oversized extra field must not erase valid, intrinsically bounded routing evidence.
    fields: dict[str, object] = {
        key: value for key, value in observations.items() if key in OBSERVATION_FIELDS
    }
    try:
        evidence = ObservationEvidence.from_document(fields)
    except ValueError:
        return ()
    return tuple(evidence.document().items())


@dataclass
class Report:
    """Track distinct logical work in the current snapshot, not transport attempts."""

    mode: ReportMode
    revision: str | None = None
    observations: dict[str, int | str] = field(default_factory=dict)
    _discovery: DiscoveryCounts | None = field(default=None, init=False)
    _progress: dict[ReportStage, _Progress] = field(init=False)
    _findings: dict[ReportStage, list[Finding]] = field(init=False)
    _lost: set[ReportStage] = field(default_factory=set, init=False)

    def __post_init__(self) -> None:
        if self.revision is not None and not SHA.fullmatch(self.revision):
            raise ValueError("invalid report revision")
        self._progress = {stage: _Progress() for stage in STAGES[self.mode]}
        self._findings = {stage: [] for stage in self._progress}

    def start(self, stage: ReportStage, ids: Iterable[Hashable]) -> None:
        """Declare the full logical work set before beginning any of it."""
        progress = self._progress[stage]
        if progress.ids is not None or progress.skipped is not None:
            raise ValueError("stage already planned")
        progress.ids = set(ids)

    def plan_authority(self, required: frozenset[Network], planned: Collection[Network]) -> bool:
        """Track the input obligation and refuse an unequal registry query plan."""
        self.start("authority", required)
        matches = len(planned) == len(required) and required == set(planned)
        self._progress["authority"].wrong_plan = not matches
        return matches

    def attempt(self, stage: ReportStage, work_id: Hashable) -> None:
        """Record one logical attempt; repeats do not increase the count."""
        progress = self._progress[stage]
        if progress.ids is None or work_id not in progress.ids:
            progress.unknown_id = True
        else:
            progress.attempted.add(work_id)

    def evaluate(self, stage: ReportStage, work_id: Hashable) -> None:
        """Record a conclusive result, positive or negative, for attempted work."""
        progress = self._progress[stage]
        if work_id not in progress.attempted:
            progress.unknown_id = True
        else:
            progress.evaluated.add(work_id)

    def finish(self, stage: ReportStage) -> None:
        """Finish only after every planned item has been evaluated."""
        progress = self._progress[stage]
        if progress.execution().reason == StageReason.WORK_UNFINISHED:
            progress.finished = True

    def skip(self, stage: ReportStage, reason: StageReason) -> None:
        """Record zero applicable work with an explicit, verifiable prerequisite."""
        progress = self._progress[stage]
        if (
            reason in _INCOMPLETE_REASONS
            or progress.ids is not None
            or progress.unknown_id
            or progress.skipped is not None
        ):
            raise ValueError("cannot skip planned work")
        progress.skipped = reason

    def supersede(self) -> None:
        """Record a conclusive negative currency check for the accepted revision."""
        currency = self._progress["currency"]
        if currency.execution().work != Work(1, 1, 1):
            raise ValueError("currency was not evaluated")
        currency.stale = True
        self.add("currency", "superseded", "main-revision-superseded")
        publication = self._progress["publication"]
        if publication.ids is None:
            self.skip("publication", StageReason.STALE_REVISION)
        else:
            publication.stale = True

    def reset(self, stage: ReportStage) -> None:
        """Discard stale work and findings; rediscovery invalidates downstream work."""
        self._progress[stage] = _Progress()
        self._findings[stage].clear()
        self._lost.discard(stage)
        if stage == "authority":
            self._discovery = None
            self.reset("feeds" if self.mode == "audit" else "publication")

    def record_discovery(self, selected_urls: int, managed_urls: int) -> None:
        """Publish distinct URL totals from fully evaluated authority prefixes."""
        if (
            self._discovery is not None
            or type(selected_urls) is not int
            or type(managed_urls) is not int
            or not 0 <= managed_urls <= selected_urls <= MAX_SELECTIONS
        ):
            raise ValueError("invalid discovery totals")
        authority = self._progress["authority"].execution()
        if authority.work.expected is not None and authority.work.expected > MAX_CANDIDATES:
            return
        if (
            authority.state == StageState.COMPLETE
            or authority.reason == StageReason.WORK_UNFINISHED
            or (selected_urls and authority.work.evaluated)
        ):
            self._discovery = DiscoveryCounts(selected_urls, managed_urls)

    def has_failure(self, stage: ReportStage) -> bool:
        """Check retained decisive evidence without inspecting the execution state."""
        return any(finding.severity == "failure" for finding in self._findings[stage])

    def _has_finding(self, stage: ReportStage, code: str, severity: ReportSeverity) -> bool:
        return any(
            finding.code == code and finding.severity == severity
            for finding in self._findings[stage]
        )

    def add(
        self, stage: ReportStage, severity: ReportSeverity, code: str, prefix: Network | None = None
    ) -> None:
        """Record a classified finding without changing execution progress."""
        if not CODE.fullmatch(code) or code in {FINDING_LIMIT, SIZE_LIMIT, RPKI_EVIDENCE_MISSING}:
            raise ValueError("invalid diagnostic code")
        if severity not in {"info", "warning", "failure", "incomplete", "superseded"}:
            raise ValueError("invalid finding severity")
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

    def _known_scope(self, stage: ReportStage) -> int | None:
        if stage == "rpki":
            prefixes = self.observations.get("prefixes")
            if type(prefixes) is int and prefixes >= 0:
                return prefixes
        if self._discovery is not None:
            if stage == "feeds":
                return self._discovery.selected_urls
            if stage == "publication" and not self.has_failure("authority"):
                authority = self.execution("authority")
                if (
                    authority.state == StageState.COMPLETE
                    or authority.reason == StageReason.WORK_UNFINISHED
                ):
                    return self._discovery.managed_urls
        return None

    def execution(self, stage: ReportStage) -> Execution:
        """Inspect execution before finalising or using a dependent result."""
        progress = self._progress[stage]
        corroborated = self._known_scope(stage)
        execution = progress.execution(corroborated or None)
        if (
            stage == "authority"
            and execution.work.expected is not None
            and execution.work.expected > MAX_CANDIDATES
        ):
            return Execution(
                StageState.INCOMPLETE,
                StageReason.WORK_INCOMPLETE,
                Work(execution.work.expected, 0, 0),
            )
        if execution.state == StageState.SKIPPED:
            inconsistent = not self._skip_justified(stage, execution.reason)
        else:
            inconsistent = (
                (
                    stage == "authority"
                    and execution.state == StageState.COMPLETE
                    and (
                        self._discovery is None
                        or not (
                            self._discovery.selected_urls
                            or self.has_failure(stage)
                            or self._has_finding(stage, OWNED_UNDISCOVERABLE, "warning")
                        )
                    )
                )
                or (
                    corroborated is not None and execution.work.expected not in {None, corroborated}
                )
                or (
                    stage in {"input", "bgp", "currency"}
                    and progress.ids is not None
                    and execution.work.expected != 1
                )
                or (
                    stage in {"rpki", "feeds", "publication"}
                    and progress.ids is not None
                    and corroborated is None
                )
            )
        if inconsistent or execution.reason == StageReason.WORK_SCOPE_MISMATCH:
            expected = corroborated
            if stage in {"input", "bgp", "currency"}:
                expected = 1
            if stage == "authority":
                expected = execution.work.expected
                return Execution(
                    StageState.INCOMPLETE,
                    StageReason.WORK_SCOPE_MISMATCH,
                    execution.work if expected else Work(None, 0, 0),
                )
            # A cardinality disagreement cannot prove that attempts belong to the actual scope.
            return Execution(
                StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, Work(expected or None, 0, 0)
            )
        return execution

    def _skip_justified(self, stage: ReportStage, reason: StageReason | None) -> bool:
        if stage == "input":
            return False
        if reason == StageReason.INVALID_INPUT:
            candidate = self.execution("input")
            return (
                candidate.state == StageState.COMPLETE
                or candidate.reason == StageReason.WORK_UNFINISHED
            ) and self.has_failure("input")
        if reason == StageReason.UNREADABLE_INPUT:
            return self.execution("input").state == StageState.INCOMPLETE and any(
                finding.severity == "incomplete" for finding in self._findings["input"]
            )
        if reason == StageReason.STALE_REVISION:
            return (
                self.mode == "publication"
                and stage in {"authority", "publication"}
                and self.execution("currency").state == StageState.SUPERSEDED
            )
        if stage == "rpki":
            if reason == StageReason.BGP_UNAVAILABLE:
                bgp = self.execution("bgp")
                return (
                    not self.observations
                    and bgp.state == StageState.INCOMPLETE
                    and bgp.work.attempted == 1
                    and any(finding.severity == "incomplete" for finding in self._findings["bgp"])
                )
            bgp = self.execution("bgp")
            return (
                reason == StageReason.NO_OBSERVED_ROUTES
                and (bgp.state == StageState.COMPLETE or bgp.reason == StageReason.WORK_UNFINISHED)
                and type(self.observations.get("prefixes")) is int
                and self.observations["prefixes"] == 0
                and self._has_finding("bgp", EMPTY_BGP, "warning")
            )
        if stage not in {"feeds", "publication"}:
            return False
        authority = self.execution("authority")
        if reason == StageReason.AUTHORITY_BLOCKED:
            return (
                authority.state == StageState.INCOMPLETE
                and (stage == "publication" or self._discovery is None)
            ) or (stage == "publication" and self.has_failure("authority"))
        currency = self.execution("currency") if stage == "publication" else None
        return (
            (
                authority.state == StageState.COMPLETE
                or authority.reason == StageReason.WORK_UNFINISHED
            )
            and self._discovery is not None
            and (
                (
                    stage == "feeds"
                    and reason == StageReason.NO_SELECTED_URLS
                    and self._discovery.selected_urls == 0
                )
                or (
                    stage == "publication"
                    and reason == StageReason.NO_MANAGED_URLS
                    and self._discovery.managed_urls == 0
                    and not self.has_failure("authority")
                    and currency is not None
                    and (
                        currency.state == StageState.COMPLETE
                        or currency.reason == StageReason.WORK_UNFINISHED
                    )
                    and self._has_finding("publication", NO_MANAGED, "warning")
                )
            )
        )

    def snapshot(self) -> ReportSnapshot:
        """Copy the final execution and bound findings without mutating execution."""
        stages = tuple((stage, self.execution(stage)) for stage in self._progress)
        findings = [finding for rows in self._findings.values() for finding in rows]
        if self.mode == "audit":
            rpki = self.execution("rpki")
            if rpki.work.expected and not rpki.work.attempted and not self._findings["rpki"]:
                findings.append(Finding("rpki", "incomplete", RPKI_EVIDENCE_MISSING))
        lost = self._lost.copy()
        _trim(findings, lost)

        def build(observations: tuple[tuple[str, int | str], ...]) -> ReportSnapshot:
            markers = (
                Finding(stage, "incomplete", FINDING_LIMIT)
                for stage in self._progress
                if stage in lost
            )
            return ReportSnapshot(
                self.mode,
                self.revision,
                stages,
                (*findings, *markers),
                observations,
                self._discovery,
            )

        if _observations_fit(self.observations):
            candidate = build(tuple(self.observations.items()))
            try:
                candidate.serialise()
            except ValueError:
                pass
            else:
                return candidate
        stage: ReportStage = "input"
        if self.execution(stage).state == StageState.COMPLETE and not self.has_failure(stage):
            stage = "bgp" if self.mode == "audit" else "publication"
        findings.append(Finding(stage, "incomplete", SIZE_LIMIT))
        _trim(findings, lost)
        return build(_bounded_routing_fields(self.observations) if self.mode == "audit" else ())

    @property
    def stages(self) -> dict[ReportStage, Execution]:
        """Return detached, typed execution values."""
        return dict(self.snapshot().stages)

    @property
    def findings(self) -> tuple[dict[str, str], ...]:
        return tuple(finding.document() for finding in self.snapshot().findings)

    @property
    def outcome(self) -> ReportOutcome:
        return self.snapshot().outcome

    def document(self) -> dict[str, object]:
        return self.snapshot().document()

    def serialise(self) -> str:
        return self.snapshot().serialise()
