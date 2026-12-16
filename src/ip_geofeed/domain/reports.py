"""Logical work and bounded public findings for the live checks."""

import re
from collections.abc import Callable, Collection, Hashable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from ipaddress import IPv4Network, IPv6Network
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
from ip_geofeed.domain.findings import (
    RPKI_FAILURE_CODES,
    RPKI_FINDING_CONTRADICTION,
    RPKI_INVALID_CODES,
    rpki_interruption_code,
)
from ip_geofeed.domain.findings import SEVERITY as SEVERITY
from ip_geofeed.domain.findings import SIZE_LIMIT as SIZE_LIMIT
from ip_geofeed.domain.findings import Finding as Finding
from ip_geofeed.domain.findings import ReportOutcome as ReportOutcome
from ip_geofeed.domain.findings import ReportSeverity as ReportSeverity
from ip_geofeed.domain.networks import Network, net_key, public_ip
from ip_geofeed.domain.obligations import AuthorityScope, CellWitness, PrefixWitness, cover
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.retention import MAX_FINDINGS as MAX_FINDINGS
from ip_geofeed.domain.retention import (
    PREREQUISITES,
    RECEIPTS_UNAVAILABLE,
    REFERENCE_COLLISION,
    discard_optional,
)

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
DELEGATED_FEED_WARNING = "delegated-feed-has-no-in-scope-data"
_SWEEP_GUARDS = frozenset(
    {"main-reference-ipc-timeout", "main-reference-ipc-unavailable", "main-reference-unavailable"}
)
_PUBLICATION_FINAL_GUARD = "publication-final-check-unavailable"
_SELECTION_GUARD = "authority-selection-mismatch"
_REPORT_ONLY_CODES = frozenset(
    {
        "main-revision-superseded",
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
    # None records an interruption with too many reasons for exact replay.
    reasons: frozenset[str] | None


def _route_batch_fits(result: Disposition | None, codes: frozenset[str]) -> bool:
    if result is Disposition.COMPLETE:
        return not codes
    if result is Disposition.FAILURE:
        return bool(codes) and RPKI_FAILURE_CODES.issuperset(codes)
    if result is not None or len(codes) != 1:
        return False
    (code,) = codes
    return rpki_interruption_code(code)


def _route_claim(result: Disposition | None, codes: frozenset[str]) -> _RouteClaim | None:
    if result is None:
        return _RouteClaim.INTERRUPTED
    if not codes:
        return None  # Direct evaluation carries no additional diagnosis.
    return _RouteClaim.NOT_FOUND if "rpki-not-found" in codes else _RouteClaim.INVALID


def _route_conflicts(
    previous: _RouteDiagnosis | None,
    actual: Disposition | None,
    result: Disposition | None,
    proposed: _RouteClaim | None,
) -> bool:
    if actual is not None and actual is not result:
        return True
    if previous is None:
        return False
    expected = None if previous.claim is _RouteClaim.INTERRUPTED else Disposition.FAILURE
    return result is not expected or (proposed is not None and proposed is not previous.claim)


@dataclass(frozen=True, slots=True)
class DiscoveryCounts:
    """Distinct URL totals from completed authority prefixes."""

    selected_urls: int
    managed_urls: int

    def __post_init__(self) -> None:
        if (
            type(self.selected_urls) is not int
            or type(self.managed_urls) is not int
            or not 0 <= self.managed_urls <= self.selected_urls <= MAX_SELECTIONS
        ):
            raise ValueError("invalid discovery totals")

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


def supports_url_guard(
    code: str, work: IdentityEvidence, execution: Execution, original: IdentityEvidence
) -> bool:
    """Check stage-level observations against frozen work rather than call order."""
    if execution.state != StageState.INCOMPLETE:
        return False
    if code == _SELECTION_GUARD:
        return not work.attempted
    if code in _SWEEP_GUARDS:
        return work.plan is not None and not work.attempted
    if code == _PUBLICATION_FINAL_GUARD:
        # An unrelated extra result is not a missing planned result. The
        # same planned gap must survive in both views of this sweep.
        if work.plan is None or work.plan != original.plan:
            return False
        return bool(work.plan.ids.difference(dict(work.results), dict(original.results)))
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

    identity: tuple[ReportMode, str | None]
    collector: object = field(repr=False)
    generation: int
    epochs: tuple[tuple[ReportStage, int], ...]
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
    route_diagnoses: tuple[tuple[Hashable, _RouteDiagnosis], ...]
    route_contributors: tuple[tuple[Finding, frozenset[Hashable]], ...]
    work_findings: tuple[tuple[ReportStage, WorkFindings], ...]

    def reset_since(self, original: ReceiptSource, stage: ReportStage) -> bool:
        return dict(self.epochs).get(stage) != dict(original.epochs).get(stage)

    def detached(self) -> tuple[ReceiptSource, bool]:
        """Copy network values and report whether all source attributes agreed with them."""
        copier = _ReceiptCopy()
        return copier.source(self), copier.intact


@dataclass(slots=True)
class _ReceiptCopy:
    """Copy known mutable network leaves, not opaque logical work IDs."""

    prefixes: dict[tuple[int, int, int], Network] = field(default_factory=dict)
    intact: bool = True

    def prefix(self, prefix: Network) -> Network:
        key = net_key(prefix)
        if (copy := self.prefixes.get(key)) is None:
            version, address, length = key
            network_type = IPv4Network if version == 4 else IPv6Network
            # Clearing host bits could turn a different attempt into a match.
            copy = network_type((address, length))
            self.prefixes[key] = copy
        # Share values within one copy, never across snapshots. Even a cache
        # hit must validate bounds: network equality omits the cached broadcast.
        self.intact &= (
            prefix == copy
            and prefix.netmask == copy.netmask
            and prefix.broadcast_address == copy.broadcast_address
        )
        return copy

    def identity(self, identity: Hashable) -> Hashable:
        return (
            self.prefix(identity) if isinstance(identity, (IPv4Network, IPv6Network)) else identity
        )

    def _copy_set[T: Hashable](self, ids: frozenset[T], copy: Callable[[T], T]) -> frozenset[T]:
        # A network mutated after insertion can occupy a stale hash bucket
        # or collapse onto another identity when rebuilding the set.
        result = frozenset(map(copy, ids))
        self.intact &= len(result) == len(ids) and all(key in ids for key in result)
        return result

    def identities(self, ids: frozenset[Hashable]) -> frozenset[Hashable]:
        if not any(isinstance(identity, (IPv4Network, IPv6Network)) for identity in ids):
            return ids
        return self._copy_set(ids, self.identity)

    def contributors(
        self, rows: tuple[tuple[Finding, frozenset[Hashable]], ...]
    ) -> tuple[tuple[Finding, frozenset[Hashable]], ...]:
        return tuple((finding, self.identities(owners)) for finding, owners in rows)

    def work(self, work: IdentityEvidence) -> IdentityEvidence:
        return IdentityEvidence(
            Plan(self.identities(work.plan.ids)) if work.plan is not None else None,
            self.identities(work.attempted),
            tuple((self.identity(key), result) for key, result in work.results),
        )

    def scope(self, scope: AuthorityScope) -> AuthorityScope:
        return replace(
            scope,
            candidate_prefixes=self._copy_set(scope.candidate_prefixes, self.prefix),
            delegation_prefixes=self._copy_set(scope.delegation_prefixes, self.prefix),
            required_prefixes=tuple(map(self.prefix, scope.required_prefixes)),
            partitions=tuple(
                replace(part, prefix=self.prefix(part.prefix)) for part in scope.partitions
            ),
        )

    def claims(self, claims: UrlClaims) -> UrlClaims:
        terminal, owner = claims.terminal, claims.warning_owner
        if terminal is not None and terminal[2] is not None:
            terminal = (terminal[0], terminal[1], self.prefix(terminal[2]))
        if owner is not None and owner[1] is not None:
            owner = (owner[0], self.prefix(owner[1]))
        return replace(claims, terminal=terminal, warning_owner=owner)

    def findings(self, work: WorkFindings) -> WorkFindings:
        return replace(
            work,
            representatives=tuple(
                (self.identity(key), finding) for key, finding in work.representatives
            ),
            contributors=self.contributors(work.contributors),
            urls=tuple((self.identity(key), self.claims(claims)) for key, claims in work.urls),
        )

    def source(self, source: ReceiptSource) -> ReceiptSource:
        # A damaged cell witness need not be the key recording the query
        # result. Copy work independently; never repair a missing work key.
        witnesses: list[PrefixWitness] = []
        for witness in source.prefixes:
            try:
                prefix = self.prefix(witness.prefix)
            except ValueError:
                self.intact = False
                continue
            if prefix.broadcast_address == witness.prefix.broadcast_address:
                witnesses.append(replace(witness, prefix=prefix))
        return replace(
            source,
            scope=self.scope(source.scope) if source.scope is not None else None,
            prefixes=tuple(witnesses),
            authority=self.work(source.authority),
            downstream=self.work(source.downstream),
            observed=(
                self._copy_set(source.observed, self.prefix)
                if source.observed is not None
                else None
            ),
            rpki=self.work(source.rpki),
            input=self.work(source.input),
            bgp=self.work(source.bgp),
            currency=self.work(source.currency),
            route_diagnoses=tuple(
                (self.identity(key), diagnosis) for key, diagnosis in source.route_diagnoses
            ),
            route_contributors=self.contributors(source.route_contributors),
            work_findings=tuple(
                (stage, self.findings(work)) for stage, work in source.work_findings
            ),
        )


def corroborated_route_work(
    observed: frozenset[Network] | None, evidence: IdentityEvidence
) -> IdentityEvidence:
    """Keep only observed, planned attempts and their conclusive results."""
    if observed is None or evidence.plan is None:
        return IdentityEvidence(None, frozenset(), ())
    plan = Plan(frozenset(observed))
    attempted = evidence.attempted & evidence.plan.ids & observed
    # A duplicate key is not a second evaluation, and conflicting values
    # cannot be resolved by the order of rows in a detached proof.
    by_route = dict(evidence.results)
    duplicates: set[Hashable] = set()
    seen: set[Hashable] = set()
    if len(by_route) != len(evidence.results):
        for route, _ in evidence.results:
            if route in seen:
                duplicates.add(route)
            seen.add(route)
    results = tuple(
        (route, result)
        for route, result in by_route.items()
        if route in attempted
        and route not in duplicates
        and result in {Disposition.COMPLETE, Disposition.FAILURE}
    )
    return IdentityEvidence(plan, attempted, results)


def corroborate_route_execution(
    observed: frozenset[Network] | None, evidence: IdentityEvidence, execution: Execution
) -> tuple[Execution, bool]:
    """Check route identities and counts together, with a v4-compatible fallback."""
    work = corroborated_route_work(observed, evidence)
    expected = len(observed) if observed else None
    if observed == frozenset() and execution.reason == StageReason.NO_OBSERVED_ROUTES:
        expected = 0
    counts = Work(expected, len(work.attempted), len(work.results))
    if work == evidence and counts == execution.work:
        # A rejected transition never enters the identity sets, but the
        # terminal reason still makes those sets ineligible for receipts.
        return execution, execution.reason != StageReason.WORK_ID_UNKNOWN
    reason = StageReason.WORK_ID_UNKNOWN if counts.attempted else StageReason.WORK_SCOPE_MISMATCH
    return Execution(StageState.INCOMPLETE, reason, counts), False


def qualify_route_findings(
    findings: Iterable[Finding],
    contributors: Mapping[Finding, frozenset[Hashable]],
    work: IdentityEvidence,
    execution: Execution,
    diagnoses: Mapping[Hashable, _RouteDiagnosis],
) -> tuple[list[Finding], bool]:
    """Check private support before publishing a labelled or redacted route finding."""
    results = dict(work.results)
    failed = {route for route, result in results.items() if result == Disposition.FAILURE}
    pending = work.attempted - results.keys()
    rows: list[Finding] = []
    diagnosed_failures = {
        route
        for route, diagnosis in diagnoses.items()
        if diagnosis.claim in {_RouteClaim.NOT_FOUND, _RouteClaim.INVALID}
    }
    supported = failed == diagnosed_failures and diagnoses.keys() - diagnosed_failures <= pending
    for finding in findings:
        if finding.stage != "rpki":
            rows.append(finding)
            continue
        if finding.code == RPKI_EVIDENCE_MISSING:
            continue  # Recompute after dropping unsupported details.
        owners = contributors.get(finding, frozenset())
        if _route_finding_supported(
            finding, owners, execution, work.attempted, failed, pending, diagnoses
        ):
            rows.append(finding)
        else:
            supported = False
    if (
        execution.state == StageState.INCOMPLETE
        and execution.work.expected
        and not execution.work.attempted
        and not any(finding.stage == "rpki" and finding.code != FINDING_LIMIT for finding in rows)
    ):
        rows.append(Finding("rpki", "incomplete", RPKI_EVIDENCE_MISSING))
    return rows, supported


def _public_route_label(prefix: Network) -> str | None:
    if public_ip(str(prefix.network_address)) and public_ip(str(prefix.broadcast_address)):
        return str(prefix)
    return None


def _route_finding_supported(
    finding: Finding,
    owners: frozenset[Hashable],
    execution: Execution,
    attempted: frozenset[Hashable],
    failed: set[Hashable],
    pending: frozenset[Hashable],
    diagnoses: Mapping[Hashable, _RouteDiagnosis],
) -> bool:
    code, severity, label = finding.code, finding.severity, finding.prefix
    if severity == "failure" and code in RPKI_FAILURE_CODES:
        eligible = owners & failed
        claim = _RouteClaim.NOT_FOUND if code == "rpki-not-found" else _RouteClaim.INVALID
    elif severity != "incomplete":
        return False
    elif code == RPKI_FINDING_CONTRADICTION:
        return label is None and any(
            (diagnosis := diagnoses.get(route)) is not None
            and diagnosis.claim is _RouteClaim.CONTRADICTED
            for route in owners & attempted
        )
    elif code in {FINDING_LIMIT, SIZE_LIMIT}:
        return label is None
    elif execution.state != StageState.INCOMPLETE or not rpki_interruption_code(code):
        return False
    elif code == "deadline-exceeded" and label is None and None in owners:
        return True
    else:
        eligible = owners & pending
        claim = _RouteClaim.INTERRUPTED
    return any(
        (diagnosis := diagnoses.get(route)) is not None
        and diagnosis.claim is claim
        and diagnosis.reasons is not None
        and code in diagnosis.reasons
        and isinstance(route, (IPv4Network, IPv6Network))
        and _public_route_label(route) == label
        for route in eligible
    )


@dataclass(frozen=True, slots=True, repr=False)
class _RouteProjection:
    """Original post-retention RPKI evidence from the private snapshot."""

    observations: ObservationEvidence | None
    observed: frozenset[Network] | None
    execution: Execution
    rpki: IdentityEvidence
    diagnoses: tuple[tuple[Hashable, _RouteDiagnosis], ...]
    contributors: tuple[tuple[Finding, frozenset[Hashable]], ...]
    projectable: bool
    findings: frozenset[Finding]

    def matches(
        self, draft: ReportDraft, execution: Execution, findings: tuple[Finding, ...]
    ) -> bool:
        source = draft.source
        return (
            self.observations == draft.observations
            and self.observed == source.observed
            and self.execution == execution
            and self.rpki == source.rpki
            and self.diagnoses == source.route_diagnoses
            and self.contributors == source.route_contributors
            and self.projectable == source.route_findings_projectable
            and self.findings == frozenset(findings)
        )

    def surviving_work(self, work: IdentityEvidence) -> IdentityEvidence:
        original = corroborated_route_work(self.observed, self.rpki)
        attempted = work.attempted & original.attempted
        original_results = dict(original.results)
        return replace(
            work,
            attempted=attempted,
            results=tuple(
                (route, result)
                for route, result in work.results
                if route in attempted and original_results.get(route) == result
            ),
        )

    def surviving_diagnoses(
        self, diagnoses: Mapping[Hashable, _RouteDiagnosis]
    ) -> dict[Hashable, _RouteDiagnosis]:
        surviving: dict[Hashable, _RouteDiagnosis] = {}
        for route, prior in self.diagnoses:
            current = diagnoses.get(route)
            if current is not None and current.claim == prior.claim:
                reasons = (current.reasons or frozenset()) & (prior.reasons or frozenset())
                surviving[route] = _RouteDiagnosis(current.claim, reasons)
        return surviving


@dataclass(frozen=True, slots=True, repr=False)
class _DraftBaseline:
    """Construction identity and original evidence, not a new verdict."""

    identity: tuple[ReportMode, str | None]
    stages: tuple[tuple[ReportStage, Execution], ...]
    findings: tuple[Finding, ...]
    observations: ObservationEvidence | None
    discovery: DiscoveryCounts | None
    source: ReceiptSource
    source_intact: bool
    bound_urls: frozenset[Hashable] | None

    def matches(self, draft: ReportDraft) -> bool:
        return (
            self.source_intact
            and self.source == draft.source
            and dict(self.stages) == dict(draft.stages)
            and self.observations == draft.observations
            and self.discovery == draft.discovery
        )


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
    _route_projection: _RouteProjection | None = field(repr=False)
    _baseline: _DraftBaseline = field(repr=False)


# Retirement and rejected admission have the same public execution. Only
# scope adoption creates this marker in the live collector. Compare by
# identity so a rejected scoped plan cannot be erased by supersession.
_RETIRED_UNSCOPED = terminal(None, StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH)


@dataclass
class Report:
    """Track distinct logical work in the current snapshot, not transport attempts."""

    mode: ReportMode
    revision: str | None = None
    _identity: tuple[ReportMode, str | None] = field(init=False, repr=False)
    # Epochs are local to one collector. This private identity travels with
    # both halves of a draft and is never part of the wire format.
    _collector: object = field(default_factory=object, init=False, repr=False)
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
    _bound_urls: frozenset[Hashable] | None = field(default=None, init=False, repr=False)
    _urls: dict[Hashable, _UrlEvidence] = field(default_factory=dict, init=False, repr=False)
    _guards: dict[ReportStage, set[str]] = field(default_factory=dict, init=False, repr=False)
    _generation: int = field(default=0, init=False)
    _epochs: dict[ReportStage, int] = field(default_factory=dict, init=False)
    _scope: AuthorityScope | None = field(default=None, init=False)
    _prefixes: dict[Network, PrefixWitness] = field(default_factory=dict, init=False)
    _observed: frozenset[Network] | None = field(default=None, init=False)
    _route_claims: dict[Hashable, _RouteDiagnosis] = field(
        default_factory=dict, init=False, repr=False
    )
    _route_contributors: dict[Finding, set[Hashable]] = field(
        default_factory=dict, init=False, repr=False
    )
    _unsupported_route_finding: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.revision is not None and not SHA.fullmatch(self.revision):
            raise ValueError("invalid report revision")
        self._identity = self.mode, self.revision
        self._progress = dict.fromkeys(STAGES[self.mode])
        self._findings = {stage: [] for stage in self._progress}

    def __setattr__(self, name: str, value: object) -> None:
        if name in {"mode", "revision"} and hasattr(self, "_identity"):
            raise AttributeError("report identity is immutable")
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        if name in {"mode", "revision"}:
            raise AttributeError("report identity is immutable")
        super().__delattr__(name)

    def start(self, stage: ReportStage, ids: Iterable[Hashable]) -> None:
        """Declare the full logical work set before beginning any of it."""
        self._require_running()
        if self._progress[stage] is not None:
            raise self._stage_error(stage, "stage already planned")
        if stage == "rpki":
            routes: set[Network] = set()
            for identity in ids:
                if not isinstance(identity, (IPv4Network, IPv6Network)):
                    raise self._stage_error(stage, "invalid RPKI route identity")
                routes.add(self._detached_route(identity))
            ids = routes
        plan = Plan(frozenset(ids))
        if stage == "authority" and len(plan.ids) > MAX_CANDIDATES:
            raise ValueError("authority scope exceeds report capacity")
        if stage == "currency" and plan.ids != {"head"}:
            raise ValueError("currency requires a head check")
        self._progress[stage] = plan
        if stage in {"feeds", "publication"}:
            self._bind_urls(stage)
            # Freeze the applicable identities now. Later discovery cannot
            # turn an unscoped diagnostic into an authorised comparison.
            if (
                self._scope is not None
                and self._known_scope(stage) is not None
                and self._registration_coverage(stage)
            ):
                self._bound_urls = frozenset(
                    url
                    for url, evidence in self._urls.items()
                    if stage == "feeds" or evidence.managed
                )
            if not self._admitted_urls(stage, plan):
                # Do not retain the caller's proposed identities as evidence
                # when they are not the selected work of this generation.
                self._unsupported_work_findings.add(stage)
                self._progress[stage] = terminal(
                    None, StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH
                )

    def _stage_error(self, stage: ReportStage, message: str) -> ValueError:
        if stage == "rpki":
            self._unsupported_route_finding = True
        return ValueError(message)

    def _detached_route(self, route: Network) -> Network:
        # Copy the route value, not caller-owned attributes or cached address bounds.
        version, address, length = net_key(route)
        try:
            detached = (
                IPv4Network((address, length)) if version == 4 else IPv6Network((address, length))
            )
        except ValueError:
            self._unsupported_route_finding = True
            raise
        if detached != route:
            raise self._stage_error("rpki", "invalid RPKI route identity")
        return detached

    def _intact_registrations(self, scope: AuthorityScope) -> bool:
        # Equal network keys can carry different cached bounds. Check each
        # occurrence before admission; never repair or replace the evidence.
        check = _ReceiptCopy()
        try:
            check.scope(scope)
            check.work(freeze(self._progress["authority"]))
            for prefix, witness in self._prefixes.items():
                check.prefix(prefix)
                check.prefix(witness.prefix)
        except ValueError:
            return False
        return check.intact

    def _registration_coverage(self, stage: ReportStage) -> bool:
        """Replay contributing registration cells before authorising downstream work."""
        scope = self._scope
        publication = stage == "publication"
        if (
            scope is None
            or self._discovery is None
            or max(
                len(scope.required_prefixes),
                len(scope.partitions),
                len(scope.candidate_prefixes),
                len(scope.delegation_prefixes),
            )
            > MAX_CANDIDATES
            or not self._intact_registrations(scope)
        ):
            return False
        plan, attempted, results = identities(self._progress["authority"])
        required = set(scope.required_prefixes)
        outcomes = dict(results)
        parts = {part.prefix: part for part in scope.partitions}
        if (
            plan is None
            or plan.ids != required
            or parts.keys() != required
            or not self._prefixes.keys() <= outcomes.keys() <= attempted <= required
            or len(required) != len(scope.required_prefixes)
            or len(parts) != len(scope.partitions)
            or len(outcomes) != len(results)
        ):
            return False
        # Partial audit can use completed queries. Publication requires
        # the full authority decision, including queries sharing one URL.
        if publication and (
            self.has_failure("authority")
            or scope.explicit_delegation_conflicts
            or self._prefixes.keys() != required
        ):
            return False
        # Multiple prefixes may legitimately select the same URL. Counting
        # URLs cannot establish that the other registrations were checked.
        managed: set[str] = set()
        delegated: set[str] = set()
        selections = 0
        for prefix, proof in self._prefixes.items():
            selections += sum(cell.reference is not None for cell in proof.cells)
            if selections > MAX_SELECTIONS:
                return False
            try:
                if cover(parts[prefix], proof.cells) != proof:
                    return False
            except ValueError:
                return False
            if outcomes[prefix] == Disposition.COMPLETE and any(
                cell.reference is None for cell in proof.cells
            ):
                return False
            for _, independent, url in proof.references:
                (delegated if independent else managed).add(url)
        return (
            (not publication or managed.isdisjoint(delegated))
            and len(managed) == self._discovery.managed_urls
            and len(managed | delegated) == self._discovery.selected_urls
        )

    def _admitted_urls(self, stage: ReportStage, plan: Plan) -> bool:
        if self._scope is None:
            # Unscoped diagnostics cannot prove URL identity or project receipts.
            return True
        if stage == "publication" and self.has_failure("authority"):
            return False
        return plan.ids == self._bound_urls and self._known_scope(stage) == len(plan.ids)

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
        self._require_running()
        if len(required) > MAX_CANDIDATES:
            return False
        if scope is not None and self.mode == "publication" and not self._confirmed_currency():
            raise ValueError("publication discovery requires confirmed currency")
        self.start("authority", required)
        self._generation += 1
        if (
            len(planned) == len(required)
            and required == set(planned)
            and (scope is None or required == set(scope.required_prefixes))
        ):
            if scope is not None:
                self._retire_unscoped("authority")
                self._retire_unscoped("publication" if self.mode == "publication" else "feeds")
            self._scope = scope
            return True
        self._progress["authority"] = terminal(
            self._progress["authority"], StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH
        )
        return False

    def attempt(self, stage: ReportStage, work_id: Hashable) -> None:
        """Record one logical attempt; repeats do not increase the count."""
        self._require_running()
        progress = self._progress[stage]
        if isinstance(progress, Terminal):
            if progress.state != StageState.INCOMPLETE:
                raise self._stage_error(stage, "cannot attempt terminal work")
            if stage == "rpki" and work_id not in progress.attempted:
                self._unsupported_route_finding = True
            return
        plan = progress.plan if isinstance(progress, Active) else progress
        if (
            not isinstance(plan, Plan)
            or (stage == "rpki" and not isinstance(work_id, (IPv4Network, IPv6Network)))
            or work_id not in plan.ids
        ):
            self._progress[stage] = terminal(
                progress, StageState.INCOMPLETE, StageReason.WORK_ID_UNKNOWN
            )
            return
        if stage == "rpki" and isinstance(work_id, (IPv4Network, IPv6Network)):
            work_id = self._detached_route(work_id)
        if isinstance(progress, Active):
            progress.attempted.add(work_id)
        else:
            self._progress[stage] = Active(plan, {work_id})

    def evaluate(
        self, stage: ReportStage, work_id: Hashable, result: Disposition = Disposition.COMPLETE
    ) -> None:
        """Record a conclusive result, positive or negative, for attempted work."""
        self._require_running()
        if not result.evaluated:
            raise self._stage_error(stage, "evaluation must be conclusive")
        if stage == "rpki":
            self._route_transition(work_id, result, frozenset(), commit=True)
            return
        progress = self._progress[stage]
        if isinstance(progress, Terminal):
            if progress.state != StageState.INCOMPLETE:
                raise self._stage_error(stage, "cannot evaluate terminal work")
            return
        if (
            isinstance(progress, Active)
            and work_id in progress.attempted
            and progress.results.get(work_id, result) == result
        ):
            if (
                stage == "input"
                and not progress.results
                and any(work is not None for key, work in self._progress.items() if key != "input")
            ):
                raise ValueError("input must precede dependent work")
            # Attempts survive a guard refresh, not permission to commit results.
            if stage == "publication" and not self._confirmed_currency():
                raise ValueError("publication requires confirmed currency")
            progress.results[work_id] = result
        else:
            self._progress[stage] = terminal(
                progress, StageState.INCOMPLETE, StageReason.WORK_ID_UNKNOWN
            )

    def finish(self, stage: ReportStage) -> None:
        """Freeze completed or interrupted work without counting retries as results."""
        self._require_running()
        progress = self._progress[stage]
        if not isinstance(progress, Terminal):
            view = describe(progress)
            if view.reason == StageReason.WORK_UNFINISHED:
                self._progress[stage] = terminal(progress, StageState.COMPLETE, None)
            else:
                self._progress[stage] = terminal(progress, view.state, view.reason)

    def skip(self, stage: ReportStage, reason: StageReason) -> None:
        """Record zero applicable work with an explicit, verifiable prerequisite."""
        if reason != StageReason.STALE_REVISION or stage not in {"authority", "publication"}:
            self._require_running()
        if reason in INCOMPLETE_REASONS or self._progress[stage] is not None:
            raise self._stage_error(stage, "cannot skip planned work")
        if (
            stage == "publication"
            and reason == StageReason.NO_MANAGED_URLS
            and self._scope is not None
            and not self._registration_coverage(stage)
        ):
            self._unsupported_work_findings.add(stage)
            self._progress[stage] = terminal(
                None, StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH
            )
            return
        self._progress[stage] = terminal(None, StageState.SKIPPED, reason)

    def _stopped(self) -> bool:
        guard = self._progress.get("currency")
        return isinstance(guard, Terminal) and guard.state == StageState.SUPERSEDED

    def _require_running(self) -> None:
        if self._stopped():
            raise ValueError("cannot resume a superseded revision")

    def _confirmed_currency(self) -> bool:
        currency = self._progress["currency"]
        view = describe(currency)
        _, _, results = identities(currency)
        return (
            view.work == Work(1, 1, 1)
            and (view.state == StageState.COMPLETE or view.reason == StageReason.WORK_UNFINISHED)
            and results[0][1] == Disposition.COMPLETE
        )

    def _check_stop_input(self) -> None:
        # Only the trusted parent can stop before input. It has no child
        # work or diagnostics. Partial input is not an empty parent.
        if self._progress["input"] is None:
            if (
                self._progress["authority"] is not None
                or self._progress["publication"] is not None
                or self._generation
                or self._discovery is not None
                or self._scope is not None
                or self._prefixes
                or any(self._findings.values())
                or self._lost
                or self._unsupported_work_findings
            ):
                raise ValueError("invalid pre-input supersession")
            return
        candidate = self.execution("input")
        if self.has_failure("input") or (
            candidate.state != StageState.COMPLETE
            and candidate.reason != StageReason.WORK_UNFINISHED
        ):
            raise ValueError("supersession requires accounted input")

    def supersede(self) -> None:
        """Record a conclusive negative currency check for the accepted revision."""
        if self.mode != "publication":
            raise ValueError("only publication checks revision currency")
        currency = self._progress["currency"]
        # Validate both transitions before replacing either stage. Counts
        # alone can survive an unknown work ID or a contradictory result.
        if not self._confirmed_currency():
            raise ValueError("currency was not evaluated")
        self._check_stop_input()
        publication = self._progress["publication"]
        plan, _, _ = identities(publication)
        # Historical, coherent results can survive a confirmed stop as
        # work counts, never as evidence of current publication.
        retired = publication is _RETIRED_UNSCOPED
        if (
            publication is not None
            and not retired
            and (
                plan is None
                or not plan.ids
                or self.has_failure("authority")
                or len(plan.ids) != self._known_scope("publication")
                or (self._scope is not None and plan.ids != self._bound_urls)
                or describe(publication).reason == StageReason.WORK_ID_UNKNOWN
            )
        ):
            raise ValueError("inconsistent publication before supersession")
        self._progress["currency"] = terminal(
            currency, StageState.SUPERSEDED, StageReason.STALE_REVISION
        )
        self._retain_finding(Finding("currency", "superseded", "main-revision-superseded"))
        if plan is None:
            if retired:
                self._clear_stage("publication")
            self.skip("publication", StageReason.STALE_REVISION)
        else:
            self._progress["publication"] = terminal(
                publication, StageState.SUPERSEDED, StageReason.STALE_REVISION
            )

    def begin_currency_check(self) -> None:
        """Replace the live guard without discarding an in-flight sweep."""
        self._require_running()
        # Guards run between downloads and before assessment. Once results
        # are committed, a new check cannot rebind them to another guard.
        sweep = self._progress["publication"]
        if isinstance(sweep, Terminal) or (isinstance(sweep, Active) and sweep.results):
            self.reset("currency")
        else:
            self._clear_stage("currency")
        self.start("currency", ("head",))

    def _clear_stage(self, stage: ReportStage) -> None:
        if stage in {"input", "currency"}:
            self._require_running()
        # A reset invalidates private evidence before the next plan exists.
        self._epochs[stage] = self._epochs.get(stage, 0) + 1
        self._progress[stage] = None
        self._clear_diagnostics(stage)

    def _retire_unscoped(self, stage: ReportStage) -> None:
        # A note about unsigned discovery can legitimately precede planning.
        # Diagnoses and their decisive flags cannot migrate to the new scope.
        notes = [row for row in self._findings[stage] if row.severity == "info"]
        prior = self._progress[stage]
        if stage != "authority" and prior is not None:
            # Only a non-empty proposal with no attempts can be discarded
            # on supersession. Skips and work begun before discovery are
            # disputed until reset, even though all lose their identities.
            self._progress[stage] = (
                _RETIRED_UNSCOPED
                if type(prior) is Plan and prior.ids
                else terminal(None, StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH)
            )
        elif len(notes) == len(self._findings[stage]) and stage not in self._lost:
            return
        self._clear_diagnostics(stage)
        self._unsupported_work_findings.add(stage)
        for note in notes:
            self._retain_finding(note)

    def _clear_diagnostics(self, stage: ReportStage) -> None:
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
            self._bound_urls = None

    def reset(self, stage: ReportStage) -> None:
        """Discard stale work and findings, including dependent evidence."""
        if stage not in {"authority", "publication"}:
            self._require_running()
        self._clear_stage(stage)
        if self._stopped():
            # Withdrawal cannot reopen work. A skipped registry has no
            # generation; a skipped sweep keeps the registry it depended on.
            if stage == "authority":
                self._generation = 0
            self.skip(stage, StageReason.STALE_REVISION)
        if stage == "input":
            # Even reusing the same logical input ID requires fresh evidence.
            self._generation = 0
            if self.mode == "audit":
                self.reset("authority")
                self.reset("bgp")
            else:
                self.reset("currency")
        elif stage == "currency":
            self.reset("authority")
        elif stage == "authority":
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
            self._route_contributors.clear()
            self._unsupported_route_finding = False

    def record_prefix(self, witness: PrefixWitness, result: Disposition) -> None:
        """Commit one actual query, only after its entire registration coverage."""
        self._require_running()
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
        observed = frozenset(self._detached_route(route) for route in origins)
        if len(observed) != evidence.prefixes:
            raise ValueError("observed origin count does not match the snapshot")
        self._observed = observed
        self._observations = evidence

    def record_discovery(self, selected_urls: int, managed_urls: int) -> None:
        """Publish distinct URL totals from fully evaluated authority prefixes."""
        self._require_running()
        counts = DiscoveryCounts(selected_urls, managed_urls)
        if self._discovery is not None:
            raise ValueError("invalid discovery totals")
        authority = describe(self._progress["authority"])
        if authority.work.expected is not None and authority.work.expected > MAX_CANDIDATES:
            return
        if (
            authority.state == StageState.COMPLETE
            or authority.reason == StageReason.WORK_UNFINISHED
            or (selected_urls and authority.work.evaluated)
        ):
            self._discovery = counts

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
        self._route_claims[route] = _RouteDiagnosis(_RouteClaim.CONTRADICTED, frozenset())
        # A shared public finding can still have support from another route.
        for finding in self._findings["rpki"][:]:
            if supports := self._route_contributors.get(finding):
                supports.discard(route)
                if not supports:
                    del self._route_contributors[finding]
                    self._findings["rpki"].remove(finding)

    def _route_progress(self, route: Hashable) -> Active | Terminal | None:
        progress = self._progress["rpki"]
        if not isinstance(progress, (Active, Terminal)) or route not in progress.attempted:
            self._unsupported_route_finding = True
            return None
        if self._observed is None or route not in self._observed:
            self._unsupported_route_finding = True
            return None
        return progress

    def record_route_result(
        self, route: Network, result: Disposition | None, codes: tuple[str, ...]
    ) -> None:
        """Record one attempted route's complete diagnosis before committing work."""
        self._require_running()
        reasons = frozenset(codes)
        if not _route_batch_fits(result, reasons):
            self._unsupported_route_finding = True
            return
        if not self._route_transition(route, result, reasons, commit=True):
            return
        if result is None:
            for code in codes:
                self.add("rpki", "incomplete", code, route)
        else:
            for code in codes:
                self.add("rpki", "failure", code, route)

    def _route_transition(
        self,
        route: Hashable,
        result: Disposition | None,
        codes: frozenset[str],
        *,
        commit: bool,
    ) -> bool:
        """Admit one route transition, preserving old work if its diagnosis is disputed."""
        if not isinstance(route, (IPv4Network, IPv6Network)) or result not in {
            None,
            Disposition.COMPLETE,
            Disposition.FAILURE,
        }:
            self._unsupported_route_finding = True
            return False
        if (progress := self._route_progress(route)) is None:
            return False
        route = self._detached_route(route)
        previous = self._route_claims.get(route)
        actual = (
            progress.results.get(route)
            if isinstance(progress, Active)
            else next((state for identity, state in progress.results if identity == route), None)
        )
        if previous is not None and previous.claim is _RouteClaim.CONTRADICTED:
            self._unsupported_route_finding |= isinstance(progress, Terminal) and (
                actual is not result or bool(codes)
            )
            return False
        proposed = _route_claim(result, codes)
        if _route_conflicts(previous, actual, result, proposed) or (
            proposed is _RouteClaim.NOT_FOUND and bool(codes & RPKI_INVALID_CODES)
        ):
            if isinstance(progress, Terminal):
                self._unsupported_route_finding = True
            self._reject_route(route)
            return False
        prior_codes = previous.reasons if previous is not None else frozenset()
        if isinstance(progress, Terminal):
            # Frozen work accepts only replays, not extra compatible reasons.
            if actual is not result or prior_codes is None or not codes <= prior_codes:
                self._unsupported_route_finding = True
            return False
        if proposed is not None:
            self._remember_route_diagnosis(route, proposed, prior_codes, codes)
        if commit and result is not None:
            progress.results[route] = result
        return True

    def _remember_route_diagnosis(
        self,
        route: Hashable,
        claim: _RouteClaim,
        prior: frozenset[str] | None,
        codes: frozenset[str],
    ) -> None:
        merged = prior | codes if prior is not None else None
        if claim is _RouteClaim.INTERRUPTED and merged is not None and len(merged) > 1:
            self._unsupported_route_finding = True
            merged = None
        self._route_claims[route] = _RouteDiagnosis(claim, merged)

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
        self._require_running()
        if not CODE.fullmatch(code) or code in _REPORT_ONLY_CODES:
            raise self._stage_error(stage, "invalid diagnostic code")
        if severity not in {"info", "warning", "failure", "incomplete"}:
            raise self._stage_error(stage, "invalid finding severity")
        # Only an explicit stage deadline is independent of a specific lookup.
        if (
            stage == "rpki"
            and prefix is None
            and (severity, code) != ("incomplete", "deadline-exceeded")
        ):
            self._unsupported_route_finding = True
            return
        prefix = self._detached_route(prefix) if stage == "rpki" and prefix is not None else prefix
        safe_prefix = _public_route_label(prefix) if prefix is not None else None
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
            if prefix is not None:
                result = Disposition.FAILURE if severity == "failure" else None
                codes = frozenset({code})
                if severity not in {"failure", "incomplete"} or not _route_batch_fits(
                    result, codes
                ):
                    self._unsupported_route_finding = True
                    return
                if not self._route_transition(prefix, result, codes, commit=False):
                    return
            self._route_contributors.setdefault(finding, set()).add(prefix)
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

    def _record_empty_publication(
        self, finding: Finding, prefix: Network | None, work_id: str | None
    ) -> bool:
        # This reserved warning explains a skip, never an attempted URL.
        if (
            self.mode == "publication"
            and (finding.stage, finding.severity) == ("publication", "warning")
            and prefix is None
            and work_id is None
            and describe(self._progress["publication"]).reason == StageReason.NO_MANAGED_URLS
        ):
            return True
        self._unsupported_work_findings.add(
            "publication" if self.mode == "publication" else "feeds"
        )
        return False

    def _record_work_finding(
        self, finding: Finding, prefix: Network | None, work_id: str | None
    ) -> bool:
        stage = finding.stage
        if finding.code == NO_MANAGED:
            return self._record_empty_publication(finding, prefix, work_id)
        identity: Hashable | None
        if stage == "authority" and finding.severity in {"warning", "failure"}:
            identity = prefix
            if prefix is None and finding.code == REFERENCE_COLLISION:
                return True  # Receipt projection checks the cross-partition contributors.
        elif stage in {"feeds", "publication"} and (
            work_id is not None or finding.severity in {"warning", "failure"}
        ):
            identity = work_id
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
            # Even without a scope, a URL interruption asserts an actual attempt.
            return self._scope is None and finding.severity != "incomplete"
        representatives = self._work_representatives.setdefault(stage, {})
        key = (identity, finding.severity, finding.code == DELEGATED_FEED_WARNING)
        if key not in representatives and len(representatives) >= 4 * MAX_SELECTIONS:
            self._unsupported_work_findings.add(stage)
            return False
        representatives.setdefault(key, finding)
        if stage in {"feeds", "publication"}:
            # A publication claim describes the URL, not one of the
            # registrations selecting it. Check labels separately at fitting.
            self._record_url_claim(identity, finding, None if stage == "publication" else prefix)
        self._work_contributors.setdefault(finding, set()).add(identity)
        return True

    def _url_eligible(self, url: str | None, finding: Finding, prefix: Network | None) -> bool:
        evidence = self._urls.get(url)
        if evidence is None or (prefix is not None and prefix not in evidence.prefixes):
            return False
        if finding.stage == "publication":
            return evidence.managed and finding.code not in {
                DELEGATED_FEED_WARNING,
                "lf-line-ending",
            }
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
                    raise self._stage_error(
                        finding.stage, "mandatory findings exceed the collection limit"
                    )
                if finding.stage == "rpki":
                    self._route_contributors.pop(removed, None)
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
        if stage == "rpki":
            execution, _ = corroborate_route_execution(self._observed, freeze(progress), execution)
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
                    and bgp.work == Work(1, 1, 0)
                    and any(
                        row.severity == "incomplete" and row.code != RECEIPTS_UNAVAILABLE
                        for row in self._findings["bgp"]
                    )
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
                and (
                    self._discovery is None
                    or (stage == "publication" and authority.reason != StageReason.WORK_UNFINISHED)
                )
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

    def _frozen_route_diagnoses(self) -> dict[Hashable, _RouteDiagnosis]:
        diagnoses = self._route_claims.copy()
        # Overflowed interruptions cannot project receipts or replay exactly.
        # Freeze only codes whose route bindings survived collection retention.
        overflow: dict[Hashable, set[str]] = {
            route: set() for route, diagnosis in diagnoses.items() if diagnosis.reasons is None
        }
        if overflow:
            for finding, owners in self._route_contributors.items():
                for route in owners & overflow.keys():
                    overflow[route].add(finding.code)
            for route, reasons in overflow.items():
                diagnoses[route] = _RouteDiagnosis(_RouteClaim.INTERRUPTED, frozenset(reasons))
        return diagnoses

    def _route_snapshot(
        self,
        rpki: IdentityEvidence,
        execution: Execution,
        diagnoses: Mapping[Hashable, _RouteDiagnosis],
    ) -> tuple[list[Finding], tuple[tuple[Finding, frozenset[Hashable]], ...], bool]:
        # Check late findings against frozen results once. No claim can rewrite
        # an evaluation or borrow another route's conclusive disposition.
        work = corroborated_route_work(self._observed, rpki)
        results = dict(work.results)
        contradicted = {
            route
            for route, diagnosis in diagnoses.items()
            if route in work.attempted
            and (
                diagnosis.claim is _RouteClaim.CONTRADICTED
                or (
                    route in results
                    and (
                        diagnosis.claim is _RouteClaim.INTERRUPTED
                        or results[route] != Disposition.FAILURE
                    )
                )
            )
        }
        unsupported = {
            route
            for route, diagnosis in diagnoses.items()
            if route not in work.attempted
            or (
                diagnosis.claim in {_RouteClaim.NOT_FOUND, _RouteClaim.INVALID}
                and route not in results
            )
        }
        rejected = contradicted | unsupported
        contributors = {
            finding: frozenset(owners - rejected)
            for finding, owners in self._route_contributors.items()
        }
        findings = list(self._findings["rpki"])
        if contradicted:
            marker = Finding("rpki", "incomplete", RPKI_FINDING_CONTRADICTION)
            findings.append(marker)
            contributors[marker] = frozenset(contradicted)
        findings, backed = qualify_route_findings(
            findings, contributors, work, execution, diagnoses
        )
        projectable = backed and not (
            self._unsupported_route_finding or unsupported or contradicted & results.keys()
        )
        retained = set(findings)
        bindings = tuple(
            (finding, owners) for finding, owners in contributors.items() if finding in retained
        )
        return findings, bindings, projectable

    def snapshot(self) -> ReportDraft:
        """Copy execution and bounded diagnostics without assigning a verdict."""
        stages = tuple((stage, self.execution(stage)) for stage in self._progress)
        routing = dict(stages).get("rpki")
        rpki_evidence = freeze(self._progress.get("rpki"))
        diagnoses = self._frozen_route_diagnoses()
        route_findings, route_contributors, route_projectable = (
            self._route_snapshot(rpki_evidence, routing, diagnoses)
            if routing is not None
            else ([], (), True)
        )
        findings = [
            finding
            for stage, rows in self._findings.items()
            for finding in (route_findings if stage == "rpki" else rows)
        ]
        findings.extend(
            Finding(stage, "incomplete", FINDING_LIMIT)
            for stage in self._progress
            if stage in self._lost
        )
        downstream: ReportStage = "feeds" if self.mode == "audit" else "publication"
        source = ReceiptSource(
            self._identity,
            self._collector,
            self._generation,
            tuple(self._epochs.items()),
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
            tuple(diagnoses.items()),
            route_contributors,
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

        observations = self.observations
        frozen_findings = tuple(findings)
        # The public draft and its private proof must not share mutable networks.
        try:
            source, source_intact = source.detached()
        except ValueError:
            # A malformed caller-held key cannot be copied safely. Strip
            # the private proof without losing a confirmed currency stop.
            empty = IdentityEvidence(None, frozenset(), ())
            source = replace(
                source,
                scope=None,
                prefixes=(),
                authority=empty,
                downstream=empty,
                input=empty,
                currency=empty,
                bgp=empty,
                rpki=empty,
                observed=None,
                route_diagnoses=(),
                route_contributors=(),
                work_findings=(),
            )
            source_intact = False
        private_source, _ = source.detached()
        baseline = _DraftBaseline(
            self._identity,
            stages,
            frozen_findings,
            observations,
            self._discovery,
            private_source,
            source_intact,
            self._bound_urls,
        )
        original = (
            _RouteProjection(
                observations,
                baseline.source.observed,
                routing,
                baseline.source.rpki,
                baseline.source.route_diagnoses,
                baseline.source.route_contributors,
                baseline.source.route_findings_projectable,
                frozenset(finding for finding in frozen_findings if finding.stage == "rpki"),
            )
            if routing is not None
            else None
        )
        return ReportDraft(
            self.mode,
            self.revision,
            stages,
            frozen_findings,
            observations,
            self._discovery,
            source,
            original,
            baseline,
        )

    @property
    def stages(self) -> dict[ReportStage, Execution]:
        """Return detached, typed execution values."""
        return dict(self.snapshot().stages)

    @property
    def findings(self) -> tuple[dict[str, str], ...]:
        return tuple(finding.document() for finding in self.snapshot().findings)
