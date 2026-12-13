"""Verify the untrusted workflow report before rendering public issue text."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self, cast

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.networks import Network, network, public_ip
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    CODE,
    EMPTY_BGP,
    FINDING_LIMIT,
    MAX_CANDIDATES,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    MAX_SELECTIONS,
    NO_MANAGED,
    OWNED_UNDISCOVERABLE,
    REPORT_VERSION,
    RPKI_EVIDENCE_MISSING,
    SEVERITY,
    SHA,
    SIZE_LIMIT,
    STAGES,
    DiscoveryCounts,
    Execution,
    Finding,
    ReportMode,
    ReportOutcome,
    ReportSeverity,
    ReportStage,
    RunBinding,
    StageReason,
    StageState,
    Work,
)

_REPORT_FIELDS = {
    "version",
    "mode",
    "revision",
    "outcome",
    "stages",
    "findings",
    "observations",
    "discovery",
}
_SUPERSEDED = "main-revision-superseded"
_DELEGATED_FEED_EMPTY = "delegated-feed-has-no-in-scope-data"
_REFERENCE_COLLISION = "managed-and-delegated-reference-collision"
_EXPLICIT_DELEGATION = "explicit-row-in-independent-delegation"
_DELEGATED_MISSES = {"delegated-reference-missing", "delegation-inherits-external-reference"}
_MANAGED_MISSES = {
    OWNED_UNDISCOVERABLE,
    "leased-reference-missing",
    # These deny a cell conclusively; unavailable lease evidence does not.
    "lease-does-not-cover-row",
    "lease-invalid",
    "lease-no-irr",
    "lease-no-route",
}
_MANAGED_FINDINGS = _MANAGED_MISSES | {"lease-evidence-unavailable", "lease-supported-by-apnic-irr"}
_SELECTION_FINDINGS = {"plaintext-whois-url-binding", "rdap-geofeed-media-type-missing"}
_AUTHORITY_INFO = {
    "geofeed-signature-not-verified",
    "plaintext-whois-url-binding",
    "lease-supported-by-apnic-irr",
}
_UNREADABLE = {
    "accepted-feed-unavailable",
    "accepted-policy-unavailable",
    "input-size-limit",
    "local-file-unavailable",
    "policy-entry-limit",
    "policy-nesting-limit",
    "policy-unavailable",
    "record-size-limit",
    "row-count-limit",
}
_REVISION_INPUT_CODES = {
    "accepted-feed-unavailable",
    "accepted-policy-unavailable",
    "candidate-not-accepted-revision",
    "policy-not-accepted-revision",
}
_RESERVED_FINDINGS: dict[str, tuple[ReportStage, ReportSeverity]] = {
    OWNED_UNDISCOVERABLE: ("authority", "warning"),
    _DELEGATED_FEED_EMPTY: ("feeds", "warning"),
    _REFERENCE_COLLISION: ("authority", "failure"),
    _EXPLICIT_DELEGATION: ("authority", "failure"),
    "delegated-reference-missing": ("authority", "failure"),
    "delegation-inherits-external-reference": ("authority", "failure"),
    "leased-reference-missing": ("authority", "failure"),
    "lease-does-not-cover-row": ("authority", "failure"),
    "lease-invalid": ("authority", "failure"),
    "lease-no-irr": ("authority", "failure"),
    "lease-no-route": ("authority", "failure"),
    "lease-evidence-unavailable": ("authority", "incomplete"),
    "ambiguous-registry-boundaries": ("authority", "incomplete"),
    "ambiguous-registry-reference": ("authority", "incomplete"),
    "contradictory-rdap-registrants": ("authority", "incomplete"),
    "rdap-whois-range-conflict": ("authority", "incomplete"),
    "rdap-whois-reference-conflict": ("authority", "incomplete"),
    "rdap-whois-registrant-conflict": ("authority", "incomplete"),
    "whois-child-range-conflict": ("authority", "incomplete"),
    "rdap-geofeed-media-type-missing": ("authority", "warning"),
    "rpki-not-found": ("rpki", "failure"),
    "rpki-invalid-asn": ("rpki", "failure"),
    "rpki-invalid-length": ("rpki", "failure"),
    "feed-http-status": ("feeds", "failure"),
    "publication-byte-mismatch": ("publication", "failure"),
    "publication-http-status": ("publication", "failure"),
    "publication-final-check-unavailable": ("publication", "incomplete"),
    "candidate-not-accepted-revision": ("input", "failure"),
    "policy-not-accepted-revision": ("input", "failure"),
}
_SKIPS = {
    StageReason.INVALID_INPUT,
    StageReason.UNREADABLE_INPUT,
    StageReason.NO_OBSERVED_ROUTES,
    StageReason.BGP_UNAVAILABLE,
    StageReason.NO_SELECTED_URLS,
    StageReason.AUTHORITY_BLOCKED,
    StageReason.NO_MANAGED_URLS,
    StageReason.STALE_REVISION,
}
_EMPTY_SCOPES = {
    StageReason.NO_OBSERVED_ROUTES,
    StageReason.NO_SELECTED_URLS,
    StageReason.NO_MANAGED_URLS,
}


def _report_envelope(
    raw: str, mode: ReportMode, revision: str, run: RunBinding | None
) -> dict[str, object]:
    if not 0 < len(raw) <= MAX_REPORT_CHARS or not raw.isascii() or not SHA.fullmatch(revision):
        raise ValueError
    report = object_fields(load_json(raw))
    fields = _REPORT_FIELDS | {"run"} if run is not None else _REPORT_FIELDS
    if (
        set(report) != fields
        or type(report["version"]) is not int
        or report["version"] != REPORT_VERSION
        or report["mode"] != mode
        or report["revision"] != revision
    ):
        raise ValueError
    if run is not None:
        binding = object_fields(report["run"])
        if set(binding) != {"id", "attempt"} or (
            RunBinding(_count(binding["id"]), _count(binding["attempt"])) != run
        ):
            raise ValueError
    return report


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _execution(value: object, stage: ReportStage) -> Execution:
    fields = object_fields(value)
    if set(fields) != {"state", "reason", "work"}:
        raise ValueError
    state_value, reason_value = fields["state"], fields["reason"]
    if not isinstance(state_value, str) or (
        reason_value is not None and not isinstance(reason_value, str)
    ):
        raise ValueError
    state = StageState(state_value)
    reason = StageReason(reason_value) if reason_value is not None else None
    counts = object_fields(fields["work"])
    if set(counts) != {"expected", "attempted", "evaluated"}:
        raise ValueError
    expected = _count(counts["expected"]) if counts["expected"] is not None else None
    attempted = _count(counts["attempted"])
    evaluated = _count(counts["evaluated"])
    work = Work(expected, attempted, evaluated)
    if not evaluated <= attempted <= (expected if expected is not None else 0):
        raise ValueError
    if expected is not None and (
        (stage == "authority" and expected > MAX_CANDIDATES and attempted != 0)
        or (stage in {"feeds", "publication"} and expected > MAX_SELECTIONS)
    ):
        raise ValueError
    if state == StageState.SKIPPED:
        valid = reason in _SKIPS and work == Work(0 if reason in _EMPTY_SCOPES else None, 0, 0)
    elif state == StageState.COMPLETE:
        valid = reason is None and expected is not None and expected == evaluated > 0
    elif state == StageState.SUPERSEDED:
        valid = reason == StageReason.STALE_REVISION and (
            (stage == "currency" and work == Work(1, 1, 1))
            or (stage == "publication" and expected is not None and expected > 0)
        )
    else:
        valid = (
            (reason == StageReason.WORK_UNKNOWN and expected is None)
            or (
                reason == StageReason.WORK_INCOMPLETE
                and expected is not None
                and evaluated < expected
            )
            or (reason == StageReason.WORK_UNFINISHED and expected == evaluated and evaluated > 0)
            or reason == StageReason.WORK_ID_UNKNOWN
            or (
                reason == StageReason.WORK_SCOPE_MISMATCH
                and (attempted == 0 or stage == "authority")
            )
        )
    if not valid or (
        stage in {"input", "bgp", "currency"}
        and state != StageState.SKIPPED
        and expected not in {None, 1}
    ):
        raise ValueError
    return Execution(state, reason, work)


def _report_stages(value: object, mode: ReportMode) -> dict[ReportStage, Execution]:
    fields = object_fields(value)
    if set(fields) != set(STAGES[mode]):
        raise ValueError
    return {stage: _execution(fields[stage], stage) for stage in STAGES[mode]}


def _finding_prefix(text: object) -> str:
    if not isinstance(text, str):
        raise ValueError
    parsed = network(text)
    if (
        str(parsed) != text
        or not public_ip(str(parsed.network_address))
        or not public_ip(str(parsed.broadcast_address))
    ):
        raise ValueError
    return text


def _finding(value: object, stages: dict[ReportStage, Execution]) -> Finding:
    item = object_fields(value)
    if set(item) - {"stage", "severity", "code", "prefix"}:
        raise ValueError
    stage, severity, code = item["stage"], item["severity"], item["code"]
    if (
        not isinstance(stage, str)
        or stage not in stages
        or not isinstance(severity, str)
        or severity not in {"info", "warning", "failure", "incomplete", "superseded"}
        or not isinstance(code, str)
        or not CODE.fullmatch(code)
    ):
        raise ValueError
    prefix = _finding_prefix(item["prefix"]) if "prefix" in item else None
    return Finding(stage, cast("ReportSeverity", severity), code, prefix)


def _ordinary_finding(finding: Finding, execution: Execution) -> bool:
    stage, severity = finding.stage, finding.severity
    state, work = execution.state, execution.work
    if severity == "incomplete":
        return state == StageState.INCOMPLETE
    if state not in {StageState.COMPLETE, StageState.INCOMPLETE}:
        return False
    scope_mismatch = execution.reason == StageReason.WORK_SCOPE_MISMATCH
    if severity == "failure":
        progress = work.attempted if stage == "authority" else work.evaluated
        return stage not in {"bgp", "currency"} and (scope_mismatch or progress > 0)
    return (
        severity == "warning"
        and stage not in {"bgp", "rpki", "currency"}
        and (scope_mismatch or work.attempted > 0)
    )


def _finding_code_fits(finding: Finding, mode: ReportMode) -> bool:
    code = finding.code
    if code == _REFERENCE_COLLISION and finding.prefix is not None:
        return False
    if code in _REVISION_INPUT_CODES and (mode != "publication" or finding.prefix is not None):
        return False
    if code in _UNREADABLE:
        return (finding.stage, finding.severity, finding.prefix) == ("input", "incomplete", None)
    expected = _RESERVED_FINDINGS.get(code)
    return expected is None or (finding.stage, finding.severity) == expected


def _check_finding(finding: Finding, mode: ReportMode, execution: Execution) -> None:
    stage, severity, code, prefix = finding.stage, finding.severity, finding.code, finding.prefix
    identity = (stage, severity, prefix)
    state, work = execution.state, execution.work
    if code in _AUTHORITY_INFO or severity == "info":
        valid = stage == "authority" and severity == "info" and code in _AUTHORITY_INFO
        valid &= state in {StageState.COMPLETE, StageState.INCOMPLETE}
    elif code == _SUPERSEDED:
        valid = identity == ("currency", "superseded", None) and state == StageState.SUPERSEDED
    elif code == EMPTY_BGP:
        valid = identity == ("bgp", "warning", None) and _accounted(execution)
    elif code == NO_MANAGED:
        valid = identity == ("publication", "warning", None) and (
            state == StageState.SKIPPED and execution.reason == StageReason.NO_MANAGED_URLS
        )
    elif code == RPKI_EVIDENCE_MISSING:
        valid = (
            identity == ("rpki", "incomplete", None)
            and state == StageState.INCOMPLETE
            and work.expected is not None
            and work.expected > 0
            and work.attempted == 0
        )
    elif code == SIZE_LIMIT:
        evaluated_stage = "bgp" if mode == "audit" else "publication"
        valid = stage in {"input", evaluated_stage} and severity == "incomplete" and prefix is None
    elif code == FINDING_LIMIT:
        valid = severity == "incomplete" and prefix is None
    else:
        valid = _ordinary_finding(finding, execution) and _finding_code_fits(finding, mode)
    if not valid:
        raise ValueError


def _report_findings(
    value: object, mode: ReportMode, stages: dict[ReportStage, Execution]
) -> dict[ReportStage, list[Finding]]:
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise ValueError
    findings: dict[ReportStage, list[Finding]] = {stage: [] for stage in stages}
    seen: set[Finding] = set()
    for item in value:
        finding = _finding(item, stages)
        if finding not in seen:
            _check_finding(finding, mode, stages[finding.stage])
            seen.add(finding)
            findings[finding.stage].append(finding)
    rpki = {finding.code for finding in findings.get("rpki", [])}
    if RPKI_EVIDENCE_MISSING in rpki and rpki - {RPKI_EVIDENCE_MISSING, FINDING_LIMIT}:
        raise ValueError
    return findings


def _observations(value: object) -> ObservationEvidence | None:
    observations = object_fields(value)
    return ObservationEvidence.from_document(observations) if observations else None


def _discovery_counts(value: object, authority: Execution) -> DiscoveryCounts | None:
    if value is None:
        if authority.state == StageState.COMPLETE:
            raise ValueError
        return None
    fields = object_fields(value)
    if set(fields) != {"selected_urls", "managed_urls"}:
        raise ValueError
    selected, managed = _count(fields["selected_urls"]), _count(fields["managed_urls"])
    if not managed <= selected <= MAX_SELECTIONS or not (
        _accounted(authority)
        or (
            authority.state == StageState.INCOMPLETE
            and authority.work.evaluated
            and (selected or authority.reason == StageReason.WORK_SCOPE_MISMATCH)
        )
    ):
        raise ValueError
    return DiscoveryCounts(selected, managed)


def _skip(execution: Execution, reason: StageReason) -> bool:
    return execution.state == StageState.SKIPPED and execution.reason == reason


def _unstarted(execution: Execution) -> bool:
    return execution.state == StageState.INCOMPLETE and execution.work == Work(None, 0, 0)


def _accounted(execution: Execution) -> bool:
    return execution.state == StageState.COMPLETE or execution.reason == StageReason.WORK_UNFINISHED


def _check_route_work(
    bgp: Execution,
    rpki: Execution,
    findings: list[Finding],
    prefixes: int | None,
) -> None:
    empty = any(finding.code == EMPTY_BGP for finding in findings)
    truncated = any(finding.code == FINDING_LIMIT for finding in findings)
    interrupted = bgp.reason == StageReason.WORK_UNFINISHED and prefixes is None
    if interrupted:
        if empty or not _unstarted(rpki):
            raise ValueError
    elif _accounted(bgp):
        if prefixes is None:
            raise ValueError
        if prefixes == 0:
            if not (
                ((empty or truncated) and _skip(rpki, StageReason.NO_OBSERVED_ROUTES))
                or (rpki.reason == StageReason.WORK_SCOPE_MISMATCH and _unstarted(rpki))
            ):
                raise ValueError
        elif (
            empty
            or rpki.state == StageState.SKIPPED
            or rpki.work.expected in {None, 0}
            or rpki.work.expected != prefixes
        ):
            raise ValueError
    elif (
        prefixes is not None
        or empty
        or not (
            _unstarted(rpki)
            or (
                _skip(rpki, StageReason.BGP_UNAVAILABLE)
                and bgp.state == StageState.INCOMPLETE
                and bgp.work.attempted == 1
                and any(finding.severity == "incomplete" for finding in findings)
            )
        )
    ):
        raise ValueError


def _check_audit(
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    prefixes: int | None,
    counts: DiscoveryCounts | None,
) -> None:
    bgp, rpki, authority, feeds = (stages[key] for key in ("bgp", "rpki", "authority", "feeds"))
    _check_route_work(bgp, rpki, findings["bgp"], prefixes)
    if counts is None:
        valid = _unstarted(feeds) or (
            authority.state == StageState.INCOMPLETE and _skip(feeds, StageReason.AUTHORITY_BLOCKED)
        )
    elif counts.selected_urls == 0:
        valid = _skip(feeds, StageReason.NO_SELECTED_URLS) or (
            feeds.reason == StageReason.WORK_SCOPE_MISMATCH and _unstarted(feeds)
        )
    else:
        valid = (
            feeds.state in {StageState.COMPLETE, StageState.INCOMPLETE}
            and feeds.work.expected == counts.selected_urls
        )
    if bgp.state == StageState.SKIPPED or authority.state == StageState.SKIPPED or not valid:
        raise ValueError


def _check_publication(
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    counts: DiscoveryCounts | None,
) -> None:
    currency, authority, publication = (
        stages[key] for key in ("currency", "authority", "publication")
    )
    stale = any(finding.code == _SUPERSEDED for finding in findings["currency"])
    if currency.state == StageState.SUPERSEDED:
        stopped = _skip(publication, StageReason.STALE_REVISION) or (
            publication.state == StageState.SUPERSEDED
            and counts is not None
            and _accounted(authority)
            and publication.work.expected == counts.managed_urls
        )
        if (
            not stale
            or not stopped
            or (
                authority.state == StageState.SKIPPED
                and not _skip(authority, StageReason.STALE_REVISION)
            )
        ):
            raise ValueError
        return
    if currency.state == StageState.SKIPPED or authority.state == StageState.SKIPPED:
        raise ValueError
    if currency.work.expected is None and (
        authority.work.expected is not None or counts is not None or publication.work.attempted
    ):
        raise ValueError
    if (
        not _accounted(authority)
        or counts is None
        or any(finding.severity == "failure" for finding in findings["authority"])
    ):
        valid = _unstarted(publication) or _skip(publication, StageReason.AUTHORITY_BLOCKED)
    elif counts.managed_urls == 0:
        valid = (
            _accounted(currency)
            and _skip(publication, StageReason.NO_MANAGED_URLS)
            and any(
                finding.code in {NO_MANAGED, FINDING_LIMIT} for finding in findings["publication"]
            )
        ) or (
            _unstarted(publication)
            and (
                currency.state == StageState.INCOMPLETE
                or publication.reason == StageReason.WORK_SCOPE_MISMATCH
            )
        )
    else:
        valid = (
            publication.state in {StageState.COMPLETE, StageState.INCOMPLETE}
            and publication.work.expected == counts.managed_urls
            and (_accounted(currency) or publication.work.evaluated == 0)
        )
    if not valid:
        raise ValueError


def _check_dependencies(
    mode: ReportMode,
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    observation: ObservationEvidence | None,
    counts: DiscoveryCounts | None,
) -> None:
    prefixes = observation.prefixes if observation is not None else None
    if prefixes is not None and mode != "audit":
        raise ValueError
    candidate = stages["input"]
    input_findings = findings["input"]
    downstream = [execution for stage, execution in stages.items() if stage != "input"]
    if candidate.state == StageState.SKIPPED:
        raise ValueError
    if any(finding.severity == "failure" for finding in input_findings):
        allowed = _accounted(candidate) and all(
            _skip(stage, StageReason.INVALID_INPUT) for stage in downstream
        )
    elif not _accounted(candidate):
        unreadable = any(
            finding.severity == "incomplete" and finding.code in _UNREADABLE
            for finding in input_findings
        )
        allowed = (
            unreadable and all(_skip(stage, StageReason.UNREADABLE_INPUT) for stage in downstream)
        ) or all(_unstarted(stage) for stage in downstream)
    else:
        if (
            counts is not None
            and counts.selected_urls == 0
            and stages["authority"].reason != StageReason.WORK_SCOPE_MISMATCH
            and not any(
                finding.severity == "failure"
                or (finding.severity == "warning" and finding.code == OWNED_UNDISCOVERABLE)
                or finding.code == FINDING_LIMIT
                for finding in findings["authority"]
            )
        ):
            raise ValueError
        if mode == "audit":
            _check_audit(stages, findings, prefixes, counts)
        else:
            _check_publication(stages, findings, counts)
        return
    if not allowed or prefixes is not None or counts is not None:
        raise ValueError


@dataclass(frozen=True, slots=True)
class DecodedReport:
    """One immutable, independently checked report at an untrusted boundary."""

    mode: ReportMode
    outcome: ReportOutcome
    stages: Mapping[ReportStage, Execution]
    findings: tuple[Finding, ...]
    observations: ObservationEvidence | None
    discovery: DiscoveryCounts | None


def decode_report(
    raw: str, mode: str, revision: str, *, run: RunBinding | None = None
) -> DecodedReport:
    """Parse once and verify schema, stage evidence and outcome independently."""
    try:
        if mode not in STAGES:
            raise ValueError
        report = _report_envelope(raw, mode, revision, run)
        stages = _report_stages(report["stages"], mode)
        findings = _report_findings(report["findings"], mode, stages)
        counts = _discovery_counts(report["discovery"], stages["authority"])
        observation = _observations(report["observations"])
        _check_dependencies(mode, stages, findings, observation, counts)
        rows = tuple(finding for members in findings.values() for finding in members)
        outcomes: list[ReportOutcome] = ["pass"]
        for execution in stages.values():
            if execution.state == StageState.INCOMPLETE:
                outcomes.append("incomplete")
            elif execution.state == StageState.SUPERSEDED:
                outcomes.append("superseded")
        outcomes.extend(finding.severity for finding in rows if finding.severity != "info")
        outcome = max(outcomes, key=SEVERITY.__getitem__)
        if report["outcome"] != outcome:
            raise ValueError
    except KeyError, ValueError, OverflowError, RecursionError:
        raise ValueError("missing or invalid report") from None
    return DecodedReport(mode, outcome, MappingProxyType(stages), rows, observation, counts)


def validate_report(
    raw: str, mode: str, revision: str, *, run: RunBinding | None = None
) -> ReportOutcome:
    """Return the independently verified outcome or reject inconsistent evidence."""
    return decode_report(raw, mode, revision, run=run).outcome


type ScopeProblem = Literal["authority-scope-unavailable", "authority-scope-mismatch"]
type EvidenceProblem = ScopeProblem | Literal["missing-or-invalid-report"]


def _prefix_label(prefix: Network) -> str | None:
    if public_ip(str(prefix.network_address)) and public_ip(str(prefix.broadcast_address)):
        return str(prefix)
    return None


def _needs_selection(finding: Finding) -> bool:
    return finding.code in _SELECTION_FINDINGS or (
        finding.stage == "feeds" and finding.code != FINDING_LIMIT
    )


@dataclass(frozen=True, slots=True)
class _MissingCells:
    managed: frozenset[str | None]
    delegated: frozenset[str | None]

    @classmethod
    def from_findings(cls, findings: tuple[Finding, ...]) -> Self:
        # Different diagnostics (or opaque prefixes) can describe the same miss.
        # Deduct at most one cell per label and policy class.
        return cls(
            frozenset(f.prefix for f in findings if f.code in _MANAGED_MISSES),
            frozenset(f.prefix for f in findings if f.code in _DELEGATED_MISSES),
        )


@dataclass(frozen=True, slots=True)
class _PolicyScope:
    cells: Mapping[str | None, tuple[int, int]]
    managed_spans: Mapping[str | None, int]
    delegated_spans: int
    conflicts: frozenset[str | None]

    @classmethod
    def derive(cls, obligations: InputObligations) -> Self:
        cells: dict[str | None, tuple[int, int]] = {}
        managed_spans: dict[str | None, int] = {}
        delegated_spans = 0
        for part in obligations.partitions:
            label = _prefix_label(part.prefix)
            managed, delegated = part.address_capacity
            old_managed, old_delegated = cells.get(label, (0, 0))
            # Queries can disagree even when prefixes nest. Only opaque labels
            # collapse together here; their address capacities still add up.
            cells[label] = old_managed + managed, old_delegated + delegated
            managed_spans[label] = managed_spans.get(label, 0) + len(part.managed)
            delegated_spans += len(part.delegated)
        return cls(
            MappingProxyType(cells),
            MappingProxyType(managed_spans),
            delegated_spans,
            frozenset(map(_prefix_label, obligations.explicit_delegation_conflicts)),
        )

    def minimum_selections(
        self,
        managed_urls: int,
        delegated_urls: int,
        missing: _MissingCells,
        findings: tuple[Finding, ...],
    ) -> int:
        # A URL may serve several spans, but each span still needs a selection.
        # A warning may cover multiple cells (or multiple opaque prefixes).
        managed_spans = sum(
            count for label, count in self.managed_spans.items() if label not in missing.managed
        )
        # A miss does not erase a verified selection for the same label.
        # Count it once, and only if delegated work cannot explain the detail.
        managed_spans += len(
            {
                finding.prefix
                for finding in findings
                if _needs_selection(finding)
                and finding.prefix in missing.managed
                and self.cells[finding.prefix][1] == 0
            }
        )
        return max(managed_urls, managed_spans) + max(delegated_urls, self.delegated_spans)

    def remaining_cells(self, label: str | None, missing: _MissingCells) -> tuple[int, int]:
        managed, delegated = self.cells.get(label, (0, 0))
        return (
            max(0, managed - int(label in missing.managed)),
            max(0, delegated - int(label in missing.delegated)),
        )

    def allows(self, finding: Finding, missing: _MissingCells) -> bool:
        """Rule out detail that cannot describe the accepted policy scope."""
        managed, delegated = self.cells.get(finding.prefix, (0, 0))
        if finding.code in _MANAGED_FINDINGS:
            return managed > 0
        if finding.code in _DELEGATED_MISSES:
            return delegated > 0
        if finding.code == _DELEGATED_FEED_EMPTY:
            return self.remaining_cells(finding.prefix, missing)[1] > 0
        if finding.code == _EXPLICIT_DELEGATION:
            return finding.prefix in self.conflicts
        if finding.code == _REFERENCE_COLLISION:
            return any(self.remaining_cells(label, missing)[0] for label in self.cells) and any(
                self.remaining_cells(label, missing)[1] for label in self.cells
            )
        if _needs_selection(finding):
            return any(self.remaining_cells(finding.prefix, missing))
        return (
            finding.stage not in {"authority", "feeds"}
            or finding.prefix is None
            or finding.prefix in self.cells
        )


def _policy_fits(
    counts: DiscoveryCounts, findings: tuple[Finding, ...], obligations: InputObligations
) -> bool:
    scope = _PolicyScope.derive(obligations)
    delegated_urls = counts.selected_urls - counts.managed_urls
    if scope.conflicts or bool(delegated_urls) != bool(obligations.delegation_prefixes):
        return False
    missing = _MissingCells.from_findings(findings)
    if not all(scope.allows(finding, missing) for finding in findings):
        return False
    # Each warning proves at least one cell lacked a reference. Multiple opaque
    # misses deduplicate on the wire, so subtract at most one for that label.
    if (
        counts.managed_urls > sum(m for m, _ in scope.cells.values()) - len(missing.managed)
        or delegated_urls > sum(d for _, d in scope.cells.values()) - len(missing.delegated)
        or scope.minimum_selections(counts.managed_urls, delegated_urls, missing, findings)
        > MAX_SELECTIONS
    ):
        return False
    if not counts.managed_urls and missing.managed != {
        label for label, (m, _) in scope.cells.items() if m
    }:
        return False
    for finding in findings:
        if _needs_selection(finding):
            managed, delegated = scope.remaining_cells(finding.prefix, missing)
            has_managed_cell = counts.managed_urls and managed > 0
            has_delegated_cell = delegated_urls and delegated > 0
            if not (has_managed_cell or has_delegated_cell):
                return False
    return True


def authority_scope_problem(
    report: DecodedReport, obligations: InputObligations | None
) -> ScopeProblem | None:
    """Corroborate positive reports without discarding proven negative diagnostics."""
    if report.outcome not in {"pass", "warning"}:
        return None
    if obligations is None:
        return "authority-scope-unavailable"
    expected = len(obligations.required_prefixes)
    if (
        report.stages["authority"].work != Work(expected, expected, expected)
        or report.discovery is None
        or not _policy_fits(report.discovery, report.findings, obligations)
    ):
        return "authority-scope-mismatch"
    return None


def render_issue_lines(
    report: DecodedReport | None,
    mode: str,
    *,
    problem: EvidenceProblem | None = None,
    obligations: InputObligations | None = None,
) -> list[str]:
    """Render already validated evidence, or a fixed safe message when unavailable."""
    if problem in {"authority-scope-unavailable", "authority-scope-mismatch"}:
        return [f"- `{mode}/authority`: **incomplete** (`{problem}`)"] + (
            _render_lines(report, obligations) if report is not None else []
        )
    if report is None or problem is not None:
        if mode not in STAGES:
            return ["- **incomplete** (invalid report mode)"]
        return [f"- `{mode}`: **incomplete** (missing or invalid report)"]
    if report.outcome == "superseded":
        return []
    return _render_lines(report, obligations)


def _render_lines(report: DecodedReport, obligations: InputObligations | None) -> list[str]:
    mode, outcome, stages, findings = report.mode, report.outcome, report.stages, report.findings
    lines = []
    scope = None if obligations is None else _PolicyScope.derive(obligations)
    missing = _MissingCells.from_findings(findings)
    statuses: dict[ReportStage, ReportOutcome] = {}
    for stage, execution in stages.items():
        statuses[stage] = "incomplete" if execution.state == StageState.INCOMPLETE else "pass"
        if outcome != "pass" and execution.state == StageState.SKIPPED:
            lines.append(f"- `{mode}/{stage}`: **skipped** (`{execution.reason}`)")
    for finding in findings:
        if finding.severity != "info":
            # Negative reports can have partial discovery. Qualify impossible
            # detail using static cells only, not live URL counts.
            if scope is not None and not scope.allows(finding, missing):
                lines.append(
                    f"- `{mode}/{finding.stage}`: **unverified detail** (reported {finding.severity})"
                )
                continue
            if SEVERITY[finding.severity] > SEVERITY[statuses[finding.stage]]:
                statuses[finding.stage] = finding.severity
            prefix = f" (`{finding.prefix}`)" if finding.prefix is not None else ""
            lines.append(
                f"- `{mode}/{finding.stage}`: `{finding.code}`{prefix} ({finding.severity})"
            )
    lines.extend(
        f"- `{mode}/{stage}`: **{status}**"
        for stage, status in statuses.items()
        if status != "pass"
    )
    return sorted(set(lines))
