"""Finalise private execution as one bounded public report."""

import json
from collections import Counter
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass, replace

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition, IdentityEvidence
from ip_geofeed.domain.obligations import PrefixWitness, cover
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    FINDING_LIMIT,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    REPORT_EXIT,
    REPORT_VERSION,
    SEVERITY,
    SIZE_LIMIT,
    STAGES,
    DiscoveryCounts,
    Execution,
    Finding,
    ReceiptSource,
    ReportDraft,
    ReportMode,
    ReportOutcome,
    ReportStage,
    StageState,
    WorkFindings,
    authority_collision,
    corroborate_route_execution,
    corroborated_route_work,
    qualify_route_findings,
    supports_url_guard,
)
from ip_geofeed.domain.retention import RECEIPTS_UNAVAILABLE, REFERENCE_COLLISION, discard_optional
from ip_geofeed.evidence.receipts import (
    MAX_GROUPS,
    MAX_RECORDS,
    GroupSelection,
    Receipts,
    absence_commitment,
    encode_receipts,
    prefix_commitment,
)

RUN_BINDING_RESERVE = 65


def _state(
    work: Hashable, attempted: frozenset[Hashable], evaluated: Mapping[Hashable, Disposition]
) -> Disposition:
    if work in evaluated:
        return evaluated[work]
    return Disposition.INCOMPLETE if work in attempted else Disposition.UNATTEMPTED


type _Incidence = dict[str, list[tuple[int, int, bool]]]


def _authority_receipts(
    snapshot: ReportDraft,
) -> tuple[tuple[Disposition, ...], _Incidence, str]:
    source = snapshot.source
    required = source.scope.required_prefixes if source.scope is not None else ()
    authority = dict(source.authority.results)
    dispositions = tuple(
        _state(prefix, source.authority.attempted, authority) for prefix in required
    )
    completed = {
        prefix for prefix, state in zip(required, dispositions, strict=True) if state.evaluated
    }
    if completed != {item.prefix for item in source.prefixes}:
        raise ValueError("authority coverage not recorded")
    if source.authority.plan is not None and source.authority.plan.ids != set(required):
        raise ValueError("authority identity mismatch")
    index = {prefix: i for i, prefix in enumerate(required)}
    by_reference: dict[str, list[tuple[int, int, bool]]] = {}
    absent: list[tuple[int, int]] = []
    partitions = (
        {part.prefix: part for part in source.scope.partitions} if source.scope is not None else {}
    )
    raw_count = 0
    for witness in source.prefixes:
        position = index[witness.prefix]
        partition_proof = partitions[witness.prefix]
        if cover(partition_proof, witness.cells) != witness:
            raise ValueError("invalid registration cell witness")
        raw_count += sum(cell.reference is not None for cell in witness.cells)
        if raw_count > MAX_RECORDS:
            raise ValueError("raw selection limit")
        if dispositions[position] == Disposition.COMPLETE and any(
            cell.reference is None for cell in witness.cells
        ):
            raise ValueError("complete disposition contradicts registration cells")
        for partition, delegated, reference in witness.references:
            by_reference.setdefault(reference, []).append((position, partition, delegated))
        absent.extend((position, partition) for partition in witness.absent)
    return dispositions, by_reference, absence_commitment(absent)


def _group_receipts(
    snapshot: ReportDraft, by_reference: _Incidence
) -> tuple[tuple[GroupSelection, ...], tuple[Disposition, ...]]:
    source = snapshot.source
    downstream = dict(source.downstream.results)
    ordered_groups: list[tuple[list[tuple[int, int, bool]], Disposition]] = []
    applicable: set[str] = set()
    managed = 0
    for url, cells in by_reference.items():
        own = any(not delegated for _, _, delegated in cells)
        managed += own
        if snapshot.mode == "audit" or own:
            applicable.add(url)
            state = _state(url, source.downstream.attempted, downstream)
        else:
            state = Disposition.EXCLUDED
        ordered_groups.append((sorted(cells), state))
    if source.downstream.plan is not None and source.downstream.plan.ids != applicable:
        raise ValueError("selected URL identity mismatch")
    discovery = snapshot.discovery
    if (discovery is None and by_reference) or (
        discovery is not None
        and (discovery.selected_urls, discovery.managed_urls) != (len(by_reference), managed)
    ):
        raise ValueError("discovery receipt mismatch")
    rows: list[GroupSelection] = []
    groups: list[Disposition] = []
    for group, (cells, state) in enumerate(sorted(ordered_groups)):
        groups.append(state)
        rows.extend(
            GroupSelection(prefix, partition, group, delegated)
            for prefix, partition, delegated in cells
        )
    if len(rows) > MAX_RECORDS or len(groups) > MAX_GROUPS:
        raise ValueError("receipt work limit")
    return tuple(sorted(rows)), tuple(groups)


def _route_commitments(snapshot: ReportDraft) -> tuple[str | None, str | None]:
    source = snapshot.source
    if not source.route_findings_projectable:
        raise ValueError("route finding lacks reconciled execution evidence")
    if source.observed is None:
        return None, None
    actual = dict(source.rpki.results)
    return (
        prefix_commitment(source.observed),
        prefix_commitment(route for route in source.observed if route in actual),
    )


def _check_conclusive_findings(snapshot: ReportDraft, findings: Iterable[Finding]) -> None:
    source = snapshot.source
    downstream = "feeds" if snapshot.mode == "audit" else "publication"
    found = {(finding.stage, finding.severity) for finding in findings}
    # Compaction keeps a representative of each actionable severity per stage.
    for stage, evidence in (
        ("input", source.input),
        ("bgp", source.bgp),
        ("currency", source.currency),
        ("authority", source.authority),
        (downstream, source.downstream),
        ("rpki", source.rpki),
    ):
        codes = {state for _, state in evidence.results}
        if Disposition.FAILURE in codes and (stage, "failure") not in found:
            raise ValueError("failure finding missing from conclusive work")
        if Disposition.WARNING in codes and (stage, "warning") not in found:
            raise ValueError("warning finding missing from conclusive work")


def _supports_work(finding: Finding, disposition: Disposition | None, byte_mismatch: bool) -> bool:
    if finding.severity == "incomplete":
        return disposition is None
    if finding.stage == "publication" and finding.severity == "warning":
        return disposition is Disposition.FAILURE and byte_mismatch
    if finding.severity == "failure":
        # Registry cells can conclusively fail before a later cell interrupts
        # the enclosing query. This does not evaluate that prefix.
        return disposition is Disposition.FAILURE or (
            finding.stage == "authority" and disposition is None
        )
    return (
        disposition is Disposition.WARNING
        or (finding.stage in {"authority", "feeds"} and disposition is None)
        or (finding.stage == "authority" and disposition is Disposition.FAILURE)
    )


type _Binding = tuple[Hashable, Finding]


@dataclass(frozen=True, slots=True)
class _WorkSupport:
    scrutinised: frozenset[Finding]
    contributors: frozenset[_Binding]
    representatives: tuple[_Binding, ...]
    guards: frozenset[Finding]
    valid: bool


def _qualified_stage(
    work: IdentityEvidence, evidence: WorkFindings
) -> tuple[set[_Binding], tuple[_Binding, ...], bool]:
    results = dict(work.results)
    urls = dict(evidence.urls)
    byte_mismatches = {
        identity
        for identity, finding in evidence.representatives
        if finding.code == "publication-byte-mismatch" and finding.severity == "failure"
    }

    def supports(identity: Hashable, finding: Finding) -> bool:
        claims = urls.get(identity)
        return (
            identity in work.attempted
            and (claims is None or claims.supports(finding))
            and _supports_work(finding, results.get(identity), identity in byte_mismatches)
        )

    supported = tuple(
        (identity, finding)
        for identity, finding in evidence.representatives
        if supports(identity, finding)
    )
    represented = {(identity, finding.severity) for identity, finding in supported}
    valid = not (evidence.unsupported or len(supported) != len(evidence.representatives)) and all(
        (identity, "failure" if disposition is Disposition.FAILURE else "warning") in represented
        for identity, disposition in results.items()
        if disposition in {Disposition.FAILURE, Disposition.WARNING}
    )
    qualified = set(supported)
    for finding, contributors in evidence.contributors:
        for identity in contributors:
            if supports(identity, finding):
                qualified.add((identity, finding))
            else:
                valid = False
    return qualified, supported, valid


def _work_support(
    source: ReceiptSource, stages: tuple[tuple[ReportStage, Execution], ...]
) -> _WorkSupport:
    executions = dict(stages)
    scrutinised: set[Finding] = set()
    pairs: set[_Binding] = set()
    representatives: list[_Binding] = []
    guards: set[Finding] = set()
    valid = True
    for stage, evidence in source.work_findings:
        work = source.authority if stage == "authority" else source.downstream
        qualified, supported, backed = _qualified_stage(work, evidence)
        valid &= backed
        scrutinised.update(row for _, row in evidence.representatives)
        scrutinised.update(row for row, _ in evidence.contributors)
        pairs.update(qualified)
        representatives.extend(supported)
        for code in evidence.guards:
            guard = Finding(stage, "incomplete", code)
            scrutinised.add(guard)
            if supports_url_guard(code, work, executions[stage]):
                guards.add(guard)
            else:
                valid = False
    return _WorkSupport(
        frozenset(scrutinised), frozenset(pairs), tuple(representatives), frozenset(guards), valid
    )


def _completed_witnesses(source: ReceiptSource) -> dict[PrefixWitness, Disposition]:
    """A collision needs completed, uniquely witnessed registration attempts."""
    work = source.authority
    if work.plan is None or source.scope is None:
        return {}
    counts = Counter(key for key, _ in work.results)
    results = dict(work.results)
    witnesses = Counter(w.prefix for w in source.prefixes)
    return {
        w: results[w.prefix]
        for w in source.prefixes
        if w.prefix in work.plan.ids
        and w.prefix in work.attempted
        and witnesses[w.prefix] == counts[w.prefix] == 1
        and results[w.prefix].evaluated
    }


def _surviving_collision(snapshot: ReportDraft) -> bool:
    original = snapshot._baseline.source
    current = snapshot.source
    if current.scope != original.scope or current.generation != original.generation:
        return False
    retained = _completed_witnesses(original).items() & _completed_witnesses(current).items()
    return authority_collision(witness for witness, _ in retained)


def _qualify_work(
    snapshot: ReportDraft, supplied_stages: tuple[tuple[ReportStage, Execution], ...]
) -> tuple[list[Finding], bool]:
    original = snapshot._baseline
    current = _work_support(snapshot.source, supplied_stages)
    before = (
        current
        if snapshot.source == original.source and supplied_stages == original.stages
        else _work_support(original.source, original.stages)
    )
    # Omitting a binding cannot exempt its finding from scrutiny. Intersect
    # contributors before redaction; a stage guard is a separate proof.
    surviving = before.contributors & current.contributors
    accepted = {row for _, row in surviving} | (current.guards & before.guards)
    rejected = set(before.scrutinised | current.scrutinised) - accepted
    valid = current.valid and before.valid and not rejected
    representatives: dict[tuple[ReportStage, str], Finding] = {}
    for pair in before.representatives:
        if pair in surviving:
            finding = pair[1]
            representatives.setdefault((finding.stage, finding.severity), finding)
    if snapshot.source.scope is not None or snapshot._baseline.source.scope is not None:
        collision = Finding("authority", "failure", REFERENCE_COLLISION)
        if _surviving_collision(snapshot) != (collision in snapshot.findings):
            valid = False
            rejected.add(collision)
    rows = [finding for finding in snapshot.findings if finding not in rejected]
    # A recorded representative can repair collection loss, never an
    # unrecorded diagnosis or a manually missing finding.
    compacted = {f.stage for f in rows if f.code == FINDING_LIMIT}
    found = {(f.stage, f.severity) for f in rows}
    rows.extend(
        finding
        for key, finding in representatives.items()
        if key[0] in compacted and key not in found
    )
    return rows, valid


def _project_receipts(snapshot: ReportDraft, findings: Iterable[Finding]) -> Receipts:
    """Project actual private work from a single frozen report."""
    _check_conclusive_findings(snapshot, findings)
    dispositions, incidence, absent = _authority_receipts(snapshot)
    rows, groups = _group_receipts(snapshot, incidence)
    observed, rpki = _route_commitments(snapshot)
    return Receipts(snapshot.source.generation, dispositions, rows, groups, absent, observed, rpki)


@dataclass(frozen=True, slots=True)
class FinalReport:
    """The frozen public evidence, its sole verdict, and its canonical ASCII line."""

    mode: ReportMode
    revision: str | None
    stages: tuple[tuple[ReportStage, Execution], ...]
    findings: tuple[Finding, ...]
    observations: ObservationEvidence | None
    discovery: DiscoveryCounts | None
    receipts: Receipts | None
    outcome: ReportOutcome
    exit_status: int
    text: str

    def document(self) -> dict[str, object]:
        """Read detached wire fields without reclassifying or encoding evidence."""
        return object_fields(load_json(self.text))


def _outcome(
    stages: tuple[tuple[ReportStage, Execution], ...], findings: Iterable[Finding]
) -> ReportOutcome:
    states = {execution.state for _, execution in stages}
    if StageState.SUPERSEDED in states:
        return "superseded"
    if StageState.INCOMPLETE in states:
        return "incomplete"
    outcome: ReportOutcome = "pass"
    for finding in findings:
        if finding.severity != "info" and SEVERITY[finding.severity] > SEVERITY[outcome]:
            outcome = finding.severity
    return outcome


def _check_observations(snapshot: ReportDraft) -> None:
    evidence = snapshot.observations
    observed = snapshot.source.observed
    if snapshot.mode == "publication":
        if evidence is not None or observed is not None:
            raise ValueError("publication cannot report BGP observations")
        return
    bgp = dict(snapshot.stages)["bgp"]
    if evidence is None:
        if bgp.state == StageState.COMPLETE or observed is not None:
            raise ValueError("completed BGP work has no observation evidence")
    elif (
        type(evidence) is not ObservationEvidence
        or observed is None
        or len(observed) != evidence.prefixes
        or bgp.work.evaluated != 1
    ):
        raise ValueError("BGP work contradicts observation evidence")


def _mark(rows: list[Finding], stage: ReportStage, code: str) -> None:
    marker = Finding(stage, "incomplete", code)
    if marker not in rows:
        rows.append(marker)


def _evidence_stage(snapshot: ReportDraft) -> ReportStage:
    return "bgp" if snapshot.mode == "audit" and snapshot.observations else "authority"


def _route_execution(snapshot: ReportDraft) -> tuple[ReportDraft, bool]:
    """Align public route execution and claims with the detached private proof."""
    original = snapshot._route_projection
    if snapshot.mode != "audit":
        if original is not None:
            raise ValueError("publication cannot include an audit route projection")
        return snapshot, True
    if original is None:
        raise ValueError("audit requires an original route projection")
    source = snapshot.source
    recorded = dict(snapshot.stages)["rpki"]
    route_findings = tuple(finding for finding in snapshot.findings if finding.stage == "rpki")
    intact = original.matches(snapshot, recorded, route_findings)
    routing, supported = corroborate_route_execution(source.observed, source.rpki, recorded)
    work = corroborated_route_work(source.observed, source.rpki)
    # Check the detached pairs before any wire fitting can discard a finding.
    counts = Counter(finding for finding, _ in source.route_contributors)
    contributors = {
        finding: owners for finding, owners in source.route_contributors if counts[finding] == 1
    }
    supported &= len(contributors) == len(source.route_contributors) and contributors.keys() <= set(
        snapshot.findings
    )
    diagnosis_counts = Counter(route for route, _ in source.route_diagnoses)
    diagnoses = {
        route: diagnosis
        for route, diagnosis in source.route_diagnoses
        if diagnosis_counts[route] == 1
    }
    supported &= len(diagnoses) == len(source.route_diagnoses)
    findings = snapshot.findings
    if not intact:
        work = original.surviving_work(work)
        routing, _ = corroborate_route_execution(source.observed, work, routing)
        original_bindings = dict(original.contributors)
        contributors = {
            finding: owners & original_bindings.get(finding, frozenset())
            for finding, owners in contributors.items()
        }
        diagnoses = original.surviving_diagnoses(diagnoses)
        findings = tuple(f for f in findings if f.stage != "rpki" or f in original.findings)
    rows, backed = qualify_route_findings(
        findings,
        contributors,
        work,
        routing,
        diagnoses,
    )
    projectable = intact and supported and backed
    if projectable and tuple(rows) == snapshot.findings:
        return snapshot, True
    return replace(
        snapshot,
        stages=tuple(
            (stage, routing if stage == "rpki" else row) for stage, row in snapshot.stages
        ),
        findings=tuple(rows),
    ), projectable


def _fit_report(
    snapshot: ReportDraft,
    rows: list[Finding],
    receipts: Receipts | None,
    encoded_receipts: dict[str, object] | None,
) -> FinalReport:
    observations = snapshot.observations
    document: dict[str, object] = {
        "version": REPORT_VERSION,
        "mode": snapshot.mode,
        "revision": snapshot.revision,
        "outcome": None,
        "stages": {stage: execution.document() for stage, execution in snapshot.stages},
        "findings": (),
        "observations": observations.document() if observations is not None else {},
        "discovery": snapshot.discovery.document() if snapshot.discovery is not None else None,
        "receipts": encoded_receipts,
    }
    while True:
        if len(rows) > MAX_FINDINGS:
            if (removed := discard_optional(rows)) is None:
                raise ValueError("mandatory findings exceed the wire limit")
            if removed.severity != "info":
                _mark(rows, removed.stage, FINDING_LIMIT)
            continue
        outcome = _outcome(snapshot.stages, rows)
        document["outcome"] = outcome
        document["findings"] = [row.document() for row in rows]
        raw = json.dumps(document, ensure_ascii=True, separators=(",", ":"))
        if len(raw) <= MAX_REPORT_CHARS - RUN_BINDING_RESERVE:
            return FinalReport(
                snapshot.mode,
                snapshot.revision,
                snapshot.stages,
                tuple(rows),
                observations,
                snapshot.discovery,
                receipts,
                outcome,
                REPORT_EXIT[outcome],
                raw,
            )
        # Each retry drops one optional row or the receipt payload.
        # Size markers are protected and at most one is added per stage.
        if (removed := discard_optional(rows)) is not None:
            if removed.severity != "info":
                _mark(rows, removed.stage, SIZE_LIMIT)
        elif receipts is not None:
            receipts = None
            document["receipts"] = None
            _mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)
            _mark(rows, _evidence_stage(snapshot), SIZE_LIMIT)
        else:
            raise ValueError("mandatory report exceeds transport limit")


def finalise_report(snapshot: ReportDraft) -> FinalReport:
    """Project and fit one detached draft; only the fitted value has a verdict."""
    original = snapshot._baseline
    if (snapshot.mode, snapshot.revision) != original.identity:
        raise ValueError("invalid report identity")
    expected = STAGES[snapshot.mode]
    if len(snapshot.stages) != len(expected) or {stage for stage, _ in snapshot.stages} != set(
        expected
    ):
        raise ValueError("invalid report stages")
    _check_observations(snapshot)
    try:
        source, source_intact = snapshot.source.detached()
    except ValueError:
        # A mutated address may no longer fit its IP family. Qualify the
        # remaining draft as-is: restoring the baseline could revive lost work.
        source, source_intact = snapshot.source, False
    if source_intact:
        snapshot = replace(snapshot, source=source)
    supplied_stages = snapshot.stages
    intact = source_intact and original.matches(snapshot)
    if not intact and (
        _outcome(original.stages, original.findings) == "superseded"
        or _outcome(snapshot.stages, snapshot.findings) == "superseded"
    ):
        # Supersession is a stop decision, not just a more severe diagnostic.
        # Restore its currency decision, never a withdrawn work attempt.
        snapshot = replace(
            snapshot,
            stages=original.stages,
            findings=original.findings,
            observations=original.observations,
            discovery=original.discovery,
        )
    snapshot, routes_match = _route_execution(snapshot)
    rows, supported = _qualify_work(snapshot, supplied_stages)
    # Multiple contributors can support the same public finding. Validate
    # ownership first, then count and serialise each finding only once.
    distinct: dict[Finding, None] = dict.fromkeys(rows)
    rows = list(distinct)
    try:
        receipts = (
            _project_receipts(snapshot, rows) if intact and supported and routes_match else None
        )
        encoded_receipts = encode_receipts(receipts) if receipts is not None else None
    except ValueError:
        receipts = None
        encoded_receipts = None
    if receipts is None:
        _mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)
    return _fit_report(snapshot, rows, receipts, encoded_receipts)
