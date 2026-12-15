"""Logical work and bounded public findings for the live checks."""

import re
from collections.abc import Collection, Hashable, Iterable
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from typing import Literal

from ip_geofeed.domain.execution import (
    INCOMPLETE_REASONS,
    Active,
    Disposition,
    IdentityEvidence,
    Plan,
    Progress,
    Terminal,
    describe,
    freeze,
    identities,
    terminal,
)
from ip_geofeed.domain.execution import Execution as Execution
from ip_geofeed.domain.execution import ReportStage as ReportStage
from ip_geofeed.domain.execution import StageReason as StageReason
from ip_geofeed.domain.execution import StageState as StageState
from ip_geofeed.domain.execution import Work as Work
from ip_geofeed.domain.findings import CODE as CODE
from ip_geofeed.domain.findings import EMPTY_BGP as EMPTY_BGP
from ip_geofeed.domain.findings import FINDING_LIMIT as FINDING_LIMIT
from ip_geofeed.domain.findings import NO_MANAGED as NO_MANAGED
from ip_geofeed.domain.findings import OWNED_UNDISCOVERABLE as OWNED_UNDISCOVERABLE
from ip_geofeed.domain.findings import RPKI_EVIDENCE_MISSING as RPKI_EVIDENCE_MISSING
from ip_geofeed.domain.findings import RPKI_FINDING_CONTRADICTION
from ip_geofeed.domain.findings import SEVERITY as SEVERITY
from ip_geofeed.domain.findings import SIZE_LIMIT as SIZE_LIMIT
from ip_geofeed.domain.findings import Finding as Finding
from ip_geofeed.domain.findings import ReportOutcome as ReportOutcome
from ip_geofeed.domain.findings import ReportSeverity as ReportSeverity
from ip_geofeed.domain.networks import Network, public_ip
from ip_geofeed.domain.obligations import AuthorityScope, CellWitness, PrefixWitness
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.retention import MAX_FINDINGS as MAX_FINDINGS
from ip_geofeed.domain.retention import PREREQUISITES, REFERENCE_COLLISION, discard_optional

type ReportMode = Literal["audit", "publication"]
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
MAX_REPORT_CHARS = 32768
REPORT_VERSION = 4
MAX_CANDIDATES = 1024
MAX_SELECTIONS = 4096
SHA = re.compile(r"[0-9a-f]{40}")
_RPKI_INVALID_CODES = frozenset({"rpki-invalid-asn", "rpki-invalid-length"})
_RPKI_FAILURE_CODES = _RPKI_INVALID_CODES | {"rpki-not-found"}
DELEGATED_FEED_WARNING = "delegated-feed-has-no-in-scope-data"
_SWEEP_GUARDS = frozenset(
    {"main-reference-ipc-timeout", "main-reference-ipc-unavailable", "main-reference-unavailable"}
)
_PUBLICATION_FINAL_GUARD = "publication-final-check-unavailable"
_SELECTION_GUARD = "authority-selection-mismatch"
_REPORT_ONLY_CODES = frozenset(
    {
        FINDING_LIMIT,
        SIZE_LIMIT,
        RPKI_EVIDENCE_MISSING,
        RPKI_FINDING_CONTRADICTION,
    }
)


class _RouteClaim(Enum):
    NOT_FOUND = auto()
    INVALID = auto()
    INTERRUPTED = auto()
    CONTRADICTED = auto()


@dataclass(frozen=True, slots=True)
class _RouteDiagnosis:
    claim: _RouteClaim
    # Exact membership permits replay while retained. An interruption is
    # bounded to one reason; discarding membership requires receipt fallback.
    reasons: frozenset[str] | None


def _route_batch_fits(result: Disposition | None, codes: frozenset[str]) -> bool:
    if result is Disposition.COMPLETE:
        return not codes
    if result is Disposition.FAILURE:
        return bool(codes) and _RPKI_FAILURE_CODES.issuperset(codes)
    if result is not None or len(codes) != 1:
        return False
    (code,) = codes
    return CODE.fullmatch(code) is not None and code not in (
        _RPKI_FAILURE_CODES | _REPORT_ONLY_CODES | {"receipt-evidence-unavailable"}
    )


def _route_finding_claim(finding: Finding) -> _RouteClaim | None:
    if finding.severity == "incomplete" and finding.code not in _RPKI_FAILURE_CODES:
        return _RouteClaim.INTERRUPTED
    if finding.severity == "failure" and finding.code == "rpki-not-found":
        return _RouteClaim.NOT_FOUND
    if finding.severity == "failure" and finding.code in _RPKI_INVALID_CODES:
        return _RouteClaim.INVALID
    return None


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
            or max(self.id, self.attempt) >= 10**20
        ):
            raise ValueError("invalid run binding")


@dataclass(frozen=True, slots=True)
class UrlClaims:
    """Private terminal and warning ownership, independent of arrival order."""

    terminal: tuple[ReportSeverity, str, Network | None] | None = None
    warning_owner: tuple[str | None, Network | None] | None = None
    warned: bool = False
    competing_terminals: bool = False
    competing_warnings: bool = False

    def supports(self, finding: Finding) -> bool:
        if self.competing_terminals:
            return False
        terminal = self.terminal
        if self.warned and terminal is not None:
            allowed = (
                ("incomplete", "deadline-exceeded")
                if finding.stage == "feeds"
                else ("failure", "publication-byte-mismatch")
            )
            if (terminal[0], terminal[1]) != allowed:
                return False
        if finding.stage == "feeds" and finding.code == DELEGATED_FEED_WARNING:
            return True  # Per-choice warnings do not claim the parser's owner.
        if finding.severity == "warning" or (
            finding.stage == "feeds" and finding.severity == "incomplete"
        ):
            if self.competing_warnings:
                return False
            if finding.stage == "feeds" and terminal is not None and self.warning_owner is not None:
                return terminal[2] == self.warning_owner[1]
        return True


@dataclass(slots=True)
class _UrlEvidence:
    prefixes: set[Network] = field(default_factory=set)
    delegated: set[Network] = field(default_factory=set)
    managed: bool = False
    claims: UrlClaims = field(default_factory=UrlClaims)


@dataclass(frozen=True, slots=True)
class WorkFindings:
    """Private support captured before public retention, scoped to one stage generation."""

    representatives: tuple[tuple[Hashable, Finding], ...]
    contributors: tuple[tuple[Finding, frozenset[Hashable]], ...]
    unsupported: bool
    urls: tuple[tuple[Hashable, UrlClaims], ...]
    guards: frozenset[str]


def supports_url_guard(code: str, work: IdentityEvidence, execution: Execution) -> bool:
    """Check stage-level observations against frozen work rather than call order."""
    if execution.state != StageState.INCOMPLETE:
        return False
    if code == _SELECTION_GUARD:
        return not work.attempted
    if code in _SWEEP_GUARDS:
        return work.plan is not None and not work.attempted
    if code == _PUBLICATION_FINAL_GUARD:
        return work.plan is not None and work.plan.ids != {identity for identity, _ in work.results}
    return code == "deadline-exceeded"


def authority_collision(prefixes: Iterable[PrefixWitness]) -> bool:
    """Corroborate the aggregate collision from completed registration witnesses."""
    managed: set[str] = set()
    delegated: set[str] = set()
    for witness in prefixes:
        for _, independent, url in witness.references:
            (delegated if independent else managed).add(url)
    return bool(managed & delegated)


@dataclass(frozen=True, slots=True)
class ReceiptSource:
    """Frozen private input to the opaque wire projection."""

    generation: int
    scope: AuthorityScope | None
    prefixes: tuple[PrefixWitness, ...]
    authority: IdentityEvidence
    downstream: IdentityEvidence
    observed: frozenset[Network] | None
    rpki: IdentityEvidence
    input: IdentityEvidence
    bgp: IdentityEvidence
    currency: IdentityEvidence
    route_findings_projectable: bool
    work_findings: tuple[tuple[ReportStage, WorkFindings], ...]


@dataclass(frozen=True, slots=True)
class ReportDraft:
    """Detached execution and findings, before receipt and wire adjudication."""

    mode: ReportMode
    revision: str | None
    stages: tuple[tuple[ReportStage, Execution], ...]
    findings: tuple[Finding, ...]
    observations: ObservationEvidence | None
    discovery: DiscoveryCounts | None
    source: ReceiptSource = field(repr=False)


@dataclass
class Report:
    """Track distinct logical work in the current snapshot, not transport attempts."""

    mode: ReportMode
    revision: str | None = None
    _observations: ObservationEvidence | None = field(default=None, init=False)
    _discovery: DiscoveryCounts | None = field(default=None, init=False)
    _progress: dict[ReportStage, Progress] = field(init=False)
    _findings: dict[ReportStage, list[Finding]] = field(init=False)
    _lost: set[ReportStage] = field(default_factory=set, init=False)
    _decisive: set[tuple[ReportStage, ReportSeverity, str | None]] = field(
        default_factory=set, init=False
    )
    _work_representatives: dict[
        ReportStage, dict[tuple[Hashable, ReportSeverity, bool], Finding]
    ] = field(default_factory=dict, init=False, repr=False)
    _work_contributors: dict[Finding, set[Hashable]] = field(
        default_factory=dict, init=False, repr=False
    )
    _unsupported_work_findings: set[ReportStage] = field(
        default_factory=set, init=False, repr=False
    )
    _urls: dict[Hashable, _UrlEvidence] = field(default_factory=dict, init=False, repr=False)
    _guards: dict[ReportStage, set[str]] = field(default_factory=dict, init=False, repr=False)
    _generation: int = field(default=0, init=False)
    _scope: AuthorityScope | None = field(default=None, init=False)
    _prefixes: dict[Network, PrefixWitness] = field(default_factory=dict, init=False)
    _observed: frozenset[Network] | None = field(default=None, init=False)
    _route_claims: dict[Hashable, _RouteDiagnosis] = field(
        default_factory=dict, init=False, repr=False
    )
    _opaque_routes: dict[Finding, set[Hashable]] = field(
        default_factory=dict, init=False, repr=False
    )
    _unsupported_route_finding: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.revision is not None and not SHA.fullmatch(self.revision):
            raise ValueError("invalid report revision")
        self._progress = dict.fromkeys(STAGES[self.mode])
        self._findings = {stage: [] for stage in self._progress}

    def start(self, stage: ReportStage, ids: Iterable[Hashable]) -> None:
        """Declare the full logical work set before beginning any of it."""
        if self._progress[stage] is not None:
            raise ValueError("stage already planned")
        self._progress[stage] = Plan(frozenset(ids))
        if stage in {"feeds", "publication"}:
            self._bind_urls(stage)

    def _bind_urls(self, stage: ReportStage) -> None:
        references = (
            (witness.prefix, delegated, url)
            for witness in self._prefixes.values()
            for _, delegated, url in witness.references
        )
        for index, (prefix, delegated, url) in enumerate(references):
            if index == MAX_SELECTIONS:
                self._unsupported_work_findings.add(stage)
                break
            evidence = self._urls.setdefault(url, _UrlEvidence())
            evidence.prefixes.add(prefix)
            if delegated:
                evidence.delegated.add(prefix)
            else:
                evidence.managed = True

    def plan_authority(
        self,
        required: frozenset[Network],
        planned: Collection[Network],
        *,
        scope: AuthorityScope | None = None,
    ) -> bool:
        """Track the input obligation and refuse an unequal registry query plan."""
        self.start("authority", required)
        self._generation += 1
        if (
            len(planned) == len(required)
            and required == set(planned)
            and (scope is None or required == set(scope.required_prefixes))
        ):
            self._scope = scope
            return True
        self._progress["authority"] = terminal(
            self._progress["authority"], StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH
        )
        return False

    def attempt(self, stage: ReportStage, work_id: Hashable) -> None:
        """Record one logical attempt; repeats do not increase the count."""
        progress = self._progress[stage]
        if isinstance(progress, Terminal):
            if progress.state != StageState.INCOMPLETE:
                raise ValueError("cannot attempt terminal work")
            return
        if isinstance(progress, Plan) and work_id in progress.ids:
            self._progress[stage] = Active(progress, {work_id})
        elif isinstance(progress, Active) and work_id in progress.plan.ids:
            progress.attempted.add(work_id)
        else:
            self._progress[stage] = terminal(
                progress, StageState.INCOMPLETE, StageReason.WORK_ID_UNKNOWN
            )

    def evaluate(
        self, stage: ReportStage, work_id: Hashable, result: Disposition = Disposition.COMPLETE
    ) -> None:
        """Record a conclusive result, positive or negative, for attempted work."""
        if not result.evaluated:
            raise ValueError("evaluation must be conclusive")
        progress = self._progress[stage]
        if isinstance(progress, Terminal):
            if progress.state != StageState.INCOMPLETE:
                raise ValueError("cannot evaluate terminal work")
            return
        if (
            stage == "rpki"
            and isinstance(progress, Active)
            and work_id in progress.attempted
            and not self._accept_route_result(progress, work_id, result)
        ):
            return
        if (
            isinstance(progress, Active)
            and work_id in progress.attempted
            and progress.results.get(work_id, result) == result
        ):
            progress.results[work_id] = result
        else:
            self._progress[stage] = terminal(
                progress, StageState.INCOMPLETE, StageReason.WORK_ID_UNKNOWN
            )

    def finish(self, stage: ReportStage) -> None:
        """Freeze completed or interrupted work without counting retries as results."""
        progress = self._progress[stage]
        if not isinstance(progress, Terminal):
            view = describe(progress)
            if view.reason == StageReason.WORK_UNFINISHED:
                self._progress[stage] = terminal(progress, StageState.COMPLETE, None)
            else:
                self._progress[stage] = terminal(progress, view.state, view.reason)

    def skip(self, stage: ReportStage, reason: StageReason) -> None:
        """Record zero applicable work with an explicit, verifiable prerequisite."""
        if reason in INCOMPLETE_REASONS or self._progress[stage] is not None:
            raise ValueError("cannot skip planned work")
        self._progress[stage] = terminal(None, StageState.SKIPPED, reason)

    def supersede(self) -> None:
        """Record a conclusive negative currency check for the accepted revision."""
        currency = self._progress["currency"]
        if describe(currency).work != Work(1, 1, 1):
            raise ValueError("currency was not evaluated")
        self._progress["currency"] = terminal(
            currency, StageState.SUPERSEDED, StageReason.STALE_REVISION
        )
        self.add("currency", "superseded", "main-revision-superseded")
        publication = self._progress["publication"]
        plan, _, _ = identities(publication)
        if plan is None:
            self.skip("publication", StageReason.STALE_REVISION)
        else:
            self._progress["publication"] = terminal(
                publication, StageState.SUPERSEDED, StageReason.STALE_REVISION
            )

    def reset(self, stage: ReportStage) -> None:
        """Discard stale work and findings; rediscovery invalidates downstream work."""
        self._progress[stage] = None
        self._findings[stage].clear()
        self._lost.discard(stage)
        self._decisive = {key for key in self._decisive if key[0] != stage}
        self._work_representatives.pop(stage, None)
        self._unsupported_work_findings.discard(stage)
        self._guards.pop(stage, None)
        self._work_contributors = {
            finding: ids
            for finding, ids in self._work_contributors.items()
            if finding.stage != stage
        }
        if stage in {"feeds", "publication"}:
            self._urls.clear()
        if stage == "authority":
            self._discovery = None
            self._scope = None
            self._prefixes.clear()
            self.reset("feeds" if self.mode == "audit" else "publication")
        elif stage == "bgp":
            self._observed = None
            self._observations = None
            self.reset("rpki")
        elif stage == "rpki":
            self._route_claims.clear()
            self._opaque_routes.clear()
            self._unsupported_route_finding = False

    def record_prefix(self, witness: PrefixWitness, result: Disposition) -> None:
        """Commit one actual query, only after its entire registration coverage."""
        prefix = witness.prefix
        progress = self._progress["authority"]
        if (
            not isinstance(progress, Active)
            or prefix not in progress.attempted
            or prefix in self._prefixes
        ):
            raise ValueError("authority receipt has no active query")
        self.evaluate("authority", prefix, result)
        self._prefixes[prefix] = witness

    def matches_selection(self, cells: Iterable[tuple[Network, CellWitness]]) -> bool:
        """Check actual fetch and delegated-cell identities against this discovery."""
        if self._scope is None:
            return not self._prefixes
        expected = {
            (prefix, cell)
            for prefix, witness in self._prefixes.items()
            for cell in witness.cells
            if cell.reference is not None
        }
        selected = tuple(cells)
        return len(selected) == len(expected) and set(selected) == expected

    @property
    def observations(self) -> ObservationEvidence | None:
        """Return the validated immutable observation, if one was collected."""
        return self._observations

    def record_observation(self, evidence: ObservationEvidence, origins: Iterable[Network]) -> None:
        """Bind the observed identity set before separately evaluating routes."""
        if (
            self.mode != "audit"
            or self._observed is not None
            or type(evidence) is not ObservationEvidence
        ):
            raise ValueError("observed origins already recorded or unavailable in this mode")
        observed = frozenset(origins)
        if len(observed) != evidence.prefixes:
            raise ValueError("observed origin count does not match the snapshot")
        self._observed = observed
        self._observations = evidence

    def record_discovery(self, selected_urls: int, managed_urls: int) -> None:
        """Publish distinct URL totals from fully evaluated authority prefixes."""
        if (
            self._discovery is not None
            or type(selected_urls) is not int
            or type(managed_urls) is not int
            or not 0 <= managed_urls <= selected_urls <= MAX_SELECTIONS
        ):
            raise ValueError("invalid discovery totals")
        authority = describe(self._progress["authority"])
        if authority.work.expected is not None and authority.work.expected > MAX_CANDIDATES:
            return
        if (
            authority.state == StageState.COMPLETE
            or authority.reason == StageReason.WORK_UNFINISHED
            or (selected_urls and authority.work.evaluated)
        ):
            self._discovery = DiscoveryCounts(selected_urls, managed_urls)

    def has_failure(self, stage: ReportStage) -> bool:
        """Keep failed authority work blocking even if its diagnosis is rejected."""
        if (stage, "failure", None) in self._decisive:
            return True
        if stage != "authority":
            return False
        progress = self._progress[stage]
        if isinstance(progress, Active):
            return Disposition.FAILURE in progress.results.values()
        return isinstance(progress, Terminal) and any(
            result == Disposition.FAILURE for _, result in progress.results
        )

    def _authority_failure_supported(self) -> bool:
        if ("authority", "failure", None) not in self._decisive:
            return False
        if self._scope is None:
            return True  # An unscoped negative can be reported with unavailable receipts.
        if self._has_finding("authority", REFERENCE_COLLISION, "failure") and authority_collision(
            self._prefixes.values()
        ):
            return True
        representatives = self._work_representatives.get("authority", {})
        return any(
            result is Disposition.FAILURE and (identity, "failure", False) in representatives
            for identity, result in identities(self._progress["authority"])[2]
        )

    def _empty_discovery_supported(self) -> bool:
        if self._authority_failure_supported() or "authority" in self._lost:
            return True
        _, attempted, evaluated = identities(self._progress["authority"])
        results = dict(evaluated)
        for finding in self._findings["authority"]:
            if finding.code != OWNED_UNDISCOVERABLE or finding.severity != "warning":
                continue
            if self._scope is None or any(
                identity in attempted and results.get(identity) is not Disposition.COMPLETE
                for identity in self._work_contributors.get(finding, ())
            ):
                return True
        return False

    def _has_finding(self, stage: ReportStage, code: str, severity: ReportSeverity) -> bool:
        return (stage, severity, code) in self._decisive

    def _reject_route(self, route: Hashable) -> None:
        """Dispute findings without changing execution that was already recorded."""
        self._route_claims[route] = _RouteDiagnosis(_RouteClaim.CONTRADICTED, None)
        # A redacted finding can still have support from another private route.
        label = str(route)
        for finding in self._findings["rpki"][:]:
            if supports := self._opaque_routes.get(finding):
                supports.discard(route)
                if not supports:
                    del self._opaque_routes[finding]
                    self._findings["rpki"].remove(finding)
            elif finding.prefix == label:
                self._findings["rpki"].remove(finding)

    def _accept_route_result(self, progress: Active, route: Hashable, result: Disposition) -> bool:
        if self._observed is None or route not in self._observed:
            return True
        diagnosis = self._route_claims.get(route)
        claim = diagnosis.claim if diagnosis is not None else None
        if claim is _RouteClaim.CONTRADICTED:
            return False
        if (
            claim == _RouteClaim.INTERRUPTED
            or (claim is not None and result != Disposition.FAILURE)
            or progress.results.get(route, result) != result
        ):
            self._reject_route(route)
            return False
        return True

    def _accept_route_finding(self, route: Network, finding: Finding) -> bool:
        progress = self._progress["rpki"]
        if (
            self._observed is None
            or route not in self._observed
            or not isinstance(progress, (Active, Terminal))
            or route not in progress.attempted
        ):
            self._unsupported_route_finding = True
            return False
        previous = self._route_claims.get(route)
        if previous is not None and previous.claim is _RouteClaim.CONTRADICTED:
            return False
        claim = _route_finding_claim(finding)
        if claim is None:
            self._unsupported_route_finding = True
            return False
        if isinstance(progress, Terminal):
            result = None if claim is _RouteClaim.INTERRUPTED else Disposition.FAILURE
            self._check_late_route_batch(route, result, frozenset({finding.code}), progress)
            return False
        result = progress.results.get(route)
        if (previous is not None and previous.claim is not claim) or (
            result is not None
            and (claim == _RouteClaim.INTERRUPTED or result != Disposition.FAILURE)
        ):
            self._reject_route(route)
            return False
        reasons = frozenset() if previous is None else previous.reasons
        if reasons is not None:
            reasons = reasons | {finding.code}
            if claim is _RouteClaim.INTERRUPTED and len(reasons) > 1:
                self._unsupported_route_finding = True
                reasons = None
        self._route_claims[route] = _RouteDiagnosis(claim, reasons)
        return True

    def record_route_result(
        self, route: Network, result: Disposition | None, codes: tuple[str, ...]
    ) -> None:
        """Record one attempted route's complete diagnosis before committing work."""
        progress = self._progress["rpki"]
        reasons = frozenset(codes)
        if (
            not isinstance(progress, (Active, Terminal))
            or self._observed is None
            or route not in self._observed
            or route not in progress.attempted
            or not _route_batch_fits(result, reasons)
        ):
            self._unsupported_route_finding = True
            return
        if isinstance(progress, Terminal):
            self._check_late_route_batch(route, result, reasons, progress)
            return
        if "rpki-not-found" in codes and _RPKI_INVALID_CODES.intersection(codes):
            self._reject_route(route)
            return
        if result is None:
            for code in codes:
                self.add("rpki", "incomplete", code, route)
        else:
            for code in codes:
                self.add("rpki", "failure", code, route)
            self.evaluate("rpki", route, result)

    def _check_late_route_batch(
        self,
        route: Network,
        result: Disposition | None,
        codes: frozenset[str],
        progress: Terminal,
    ) -> None:
        previous = self._route_claims.get(route)
        actual = next((state for identity, state in progress.results if identity == route), None)
        if actual is result and (
            (previous is None and result is Disposition.COMPLETE)
            or (
                previous is not None
                and previous.claim is not _RouteClaim.CONTRADICTED
                and previous.reasons is not None
                and codes <= previous.reasons
            )
        ):
            return
        # A new batch cannot add work or reasons to frozen evidence.
        self._unsupported_route_finding = True
        if previous is not None and previous.claim is _RouteClaim.CONTRADICTED:
            return
        if result is None:
            proposed = _RouteClaim.INTERRUPTED
        elif result is Disposition.COMPLETE:
            proposed = None
        elif "rpki-not-found" in codes:
            proposed = _RouteClaim.NOT_FOUND
        else:
            proposed = _RouteClaim.INVALID
        if (
            (previous is not None and previous.claim is not proposed)
            or (actual is not None and actual is not result)
            or (proposed is _RouteClaim.NOT_FOUND and _RPKI_INVALID_CODES.intersection(codes))
        ):
            self._reject_route(route)

    def add(
        self,
        stage: ReportStage,
        severity: ReportSeverity,
        code: str,
        prefix: Network | None = None,
        *,
        work_id: str | None = None,
    ) -> None:
        """Record a classified finding without changing execution progress."""
        if not CODE.fullmatch(code) or code in _REPORT_ONLY_CODES:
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
        if (
            stage in {"feeds", "publication"}
            and severity == "incomplete"
            and not self._url_interruption_fits(finding, prefix, work_id)
        ):
            self._unsupported_work_findings.add(stage)
            return
        if not self._record_work_finding(finding, prefix, work_id):
            return
        if stage == "rpki":
            if prefix is None and severity == "failure":
                self._unsupported_route_finding = True
                return
            if prefix is not None and not self._accept_route_finding(prefix, finding):
                return
            if safe_prefix is None:
                origin = prefix if self._observed is not None and prefix in self._observed else None
                self._opaque_routes.setdefault(finding, set()).add(origin)
        self._retain_finding(finding)

    def _url_interruption_fits(
        self, finding: Finding, prefix: Network | None, work_id: str | None
    ) -> bool:
        # These guards describe a stage, not a URL read. Other interruption
        # codes are open-ended but must be bound to an actual URL attempt.
        code = finding.code
        if code in _SWEEP_GUARDS or code == _PUBLICATION_FINAL_GUARD:
            if finding.stage != "publication":
                return False
        elif code != _SELECTION_GUARD and not (code == "deadline-exceeded" and work_id is None):
            return work_id is not None
        if prefix is not None or work_id is not None:
            return False
        self._guards.setdefault(finding.stage, set()).add(code)
        return True

    def _record_work_finding(
        self, finding: Finding, prefix: Network | None, work_id: str | None
    ) -> bool:
        stage = finding.stage
        identity: Hashable | None
        if stage == "authority" and finding.severity in {"warning", "failure"}:
            identity = prefix
            if prefix is None and finding.code == REFERENCE_COLLISION:
                return True  # Receipt projection checks the cross-partition contributors.
        elif stage in {"feeds", "publication"} and (
            work_id is not None or finding.severity in {"warning", "failure"}
        ):
            identity = work_id
            if finding.code == NO_MANAGED:
                return True  # The skip checks discovery and currency, not per-URL work.
            if self._scope is not None and not self._url_eligible(work_id, finding, prefix):
                self._unsupported_work_findings.add(stage)
                return False
        else:
            return True
        # No identity can be inferred from a label or an unscoped diagnostic.
        # Unscoped reports cannot project receipts; retain their diagnostic text.
        if self._scope is None and identity is None:
            self._unsupported_work_findings.add(stage)
            return True
        progress = self._progress[stage]
        if (
            identity is None
            or not isinstance(progress, (Active, Terminal))
            or identity not in progress.attempted
        ):
            self._unsupported_work_findings.add(stage)
            return self._scope is None
        representatives = self._work_representatives.setdefault(stage, {})
        key = (identity, finding.severity, finding.code == DELEGATED_FEED_WARNING)
        if key not in representatives and len(representatives) >= 4 * MAX_SELECTIONS:
            self._unsupported_work_findings.add(stage)
            return False
        representatives.setdefault(key, finding)
        if stage in {"feeds", "publication"}:
            self._record_url_claim(identity, finding, prefix)
        self._work_contributors.setdefault(finding, set()).add(identity)
        return True

    def _url_eligible(self, url: str | None, finding: Finding, prefix: Network | None) -> bool:
        evidence = self._urls.get(url)
        if evidence is None or (prefix is not None and prefix not in evidence.prefixes):
            return False
        if finding.code == DELEGATED_FEED_WARNING:
            return prefix in evidence.delegated
        if finding.code == "lf-line-ending":
            return not evidence.managed
        if finding.code == "fetched-publication-requires-crlf":
            return evidence.managed
        return True

    def _record_url_claim(
        self, identity: Hashable, finding: Finding, prefix: Network | None
    ) -> None:
        evidence = self._urls.setdefault(identity, _UrlEvidence())
        claims = evidence.claims
        if finding.severity in {"failure", "incomplete"}:
            claim = (finding.severity, finding.code, prefix)
            evidence.claims = replace(
                claims,
                terminal=claims.terminal or claim,
                competing_terminals=claims.competing_terminals
                or claims.terminal not in {None, claim},
            )
        elif finding.severity == "warning":
            if finding.code == DELEGATED_FEED_WARNING:
                evidence.claims = replace(claims, warned=True)
            else:
                owner = (finding.code if finding.stage == "publication" else None, prefix)
                evidence.claims = replace(
                    claims,
                    warned=True,
                    warning_owner=claims.warning_owner or owner,
                    competing_warnings=claims.competing_warnings
                    or claims.warning_owner not in {None, owner},
                )

    def _retain_finding(self, finding: Finding) -> None:
        self._decisive.add((finding.stage, finding.severity, None))
        if finding.code in PREREQUISITES or finding.code == OWNED_UNDISCOVERABLE:
            self._decisive.add((finding.stage, finding.severity, finding.code))
        rows = self._findings[finding.stage]
        if finding not in rows:
            rows.append(finding)
            if len(rows) > MAX_FINDINGS:
                removed = discard_optional(rows)
                if removed is None:
                    raise ValueError("mandatory findings exceed the collection limit")
                if finding.stage == "rpki":
                    self._opaque_routes.pop(removed, None)
                self._work_contributors.pop(removed, None)
                if removed.severity != "info":
                    self._lost.add(finding.stage)

    def _known_scope(self, stage: ReportStage) -> int | None:
        if stage == "rpki" and self.observations is not None:
            return self.observations.prefixes
        if self._discovery is not None:
            if stage == "feeds":
                return self._discovery.selected_urls
            if stage == "publication" and not self._authority_failure_supported():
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
        if stage in {"feeds", "publication"} and progress is None and corroborated == 0:
            return Execution(
                StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, Work(None, 0, 0)
            )
        execution = describe(progress, corroborated or None)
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
                    and (
                        (execution.state == StageState.COMPLETE and self._discovery is None)
                        or not (
                            self._discovery is None
                            or self._discovery.selected_urls
                            or self._empty_discovery_supported()
                        )
                    )
                )
                or (
                    corroborated is not None and execution.work.expected not in {None, corroborated}
                )
                or (
                    stage in {"input", "bgp", "currency"}
                    and identities(progress)[0] is not None
                    and execution.work.expected != 1
                )
                or (
                    stage in {"rpki", "feeds", "publication"}
                    and identities(progress)[0] is not None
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
            return (
                self.execution("input").state == StageState.INCOMPLETE
                and ("input", "incomplete", None) in self._decisive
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
                    and ("bgp", "incomplete", None) in self._decisive
                )
            bgp = self.execution("bgp")
            return (
                reason == StageReason.NO_OBSERVED_ROUTES
                and (bgp.state == StageState.COMPLETE or bgp.reason == StageReason.WORK_UNFINISHED)
                and self.observations is not None
                and self.observations.prefixes == 0
                and self._has_finding("bgp", EMPTY_BGP, "warning")
            )
        if stage not in {"feeds", "publication"}:
            return False
        authority = self.execution("authority")
        if reason == StageReason.AUTHORITY_BLOCKED:
            return (
                authority.state == StageState.INCOMPLETE
                and (stage == "publication" or self._discovery is None)
            ) or (stage == "publication" and self._authority_failure_supported())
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
                    and not self._authority_failure_supported()
                    and currency is not None
                    and (
                        currency.state == StageState.COMPLETE
                        or currency.reason == StageReason.WORK_UNFINISHED
                    )
                    and self._has_finding("publication", NO_MANAGED, "warning")
                )
            )
        )

    def _route_snapshot(self, rpki: IdentityEvidence) -> tuple[list[Finding], bool]:
        # Check late findings against frozen results once. No claim can rewrite
        # an evaluation or borrow another route's conclusive disposition.
        results = dict(rpki.results)
        contradicted = {
            route
            for route, diagnosis in self._route_claims.items()
            if diagnosis.claim is _RouteClaim.CONTRADICTED
            or (
                route in results
                and (
                    diagnosis.claim is _RouteClaim.INTERRUPTED
                    or results[route] != Disposition.FAILURE
                )
            )
        }
        unsupported = {
            route
            for route, diagnosis in self._route_claims.items()
            if diagnosis.claim in {_RouteClaim.NOT_FOUND, _RouteClaim.INVALID}
            and route not in results
        }
        rejected = contradicted | unsupported
        labels = {str(route) for route in rejected}
        findings = [
            finding
            for finding in self._findings.get("rpki", ())
            if finding.prefix not in labels
            and (finding.prefix is not None or self._opaque_routes.get(finding, {None}) - rejected)
        ]
        if contradicted:
            findings.append(Finding("rpki", "incomplete", RPKI_FINDING_CONTRADICTION))
        missing_failure = any(
            result == Disposition.FAILURE and route not in self._route_claims
            for route, result in results.items()
        )
        projectable = not (
            self._unsupported_route_finding
            or unsupported
            or contradicted & results.keys()
            or missing_failure
        )
        return findings, projectable

    def snapshot(self) -> ReportDraft:
        """Copy execution and bounded diagnostics without assigning a verdict."""
        stages = tuple((stage, self.execution(stage)) for stage in self._progress)
        rpki_evidence = freeze(self._progress.get("rpki"))
        route_findings, route_projectable = self._route_snapshot(rpki_evidence)
        findings = [
            finding
            for stage, rows in self._findings.items()
            for finding in (route_findings if stage == "rpki" else rows)
        ]
        if self.mode == "audit":
            rpki = self.execution("rpki")
            if rpki.work.expected and not rpki.work.attempted and not self._findings["rpki"]:
                findings.append(Finding("rpki", "incomplete", RPKI_EVIDENCE_MISSING))
        findings.extend(
            Finding(stage, "incomplete", FINDING_LIMIT)
            for stage in self._progress
            if stage in self._lost
        )
        downstream: ReportStage = "feeds" if self.mode == "audit" else "publication"
        source = ReceiptSource(
            self._generation,
            self._scope,
            tuple(self._prefixes.values()),
            freeze(self._progress["authority"]),
            freeze(self._progress[downstream]),
            self._observed,
            rpki_evidence,
            freeze(self._progress["input"]),
            freeze(self._progress.get("bgp")),
            freeze(self._progress.get("currency")),
            route_projectable,
            tuple(
                (
                    stage,
                    WorkFindings(
                        tuple(
                            (key[0], row)
                            for key, row in self._work_representatives.get(stage, {}).items()
                        ),
                        tuple(
                            (row, frozenset(self._work_contributors[row]))
                            for row in self._findings[stage]
                            if row in self._work_contributors
                        ),
                        stage in self._unsupported_work_findings,
                        tuple((url, entry.claims) for url, entry in self._urls.items())
                        if stage == downstream
                        else (),
                        frozenset(self._guards.get(stage, ())),
                    ),
                )
                for stage in (("authority", downstream))
            ),
        )

        return ReportDraft(
            self.mode,
            self.revision,
            stages,
            tuple(findings),
            self.observations,
            self._discovery,
            source,
        )

    @property
    def stages(self) -> dict[ReportStage, Execution]:
        """Return detached, typed execution values."""
        return dict(self.snapshot().stages)

    @property
    def findings(self) -> tuple[dict[str, str], ...]:
        return tuple(finding.document() for finding in self.snapshot().findings)
