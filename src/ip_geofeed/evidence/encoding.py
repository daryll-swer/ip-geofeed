"""Finalise private execution as one bounded public report."""

import json
from collections import Counter
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass, replace

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition, IdentityEvidence, StageReason, Work
from ip_geofeed.domain.findings import EMPTY_BGP, INPUT_ADVISORIES, NO_MANAGED, OWNED_UNDISCOVERABLE
from ip_geofeed.domain.obligations import PrefixPartition, PrefixWitness, cover
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    DELEGATED_FEED_WARNING,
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
MAX_DRAFT_ADDITIONS = 2 * MAX_FINDINGS  # Allow a full public batch and its replay.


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
    # A duplicate key is ambiguous, not last-writer-wins. A missing
    # disposition can mean interruption, so do not just drop the key.
    ambiguous = {
        key
        for rows in (work.results, evidence.urls)
        for key, count in Counter(identity for identity, _ in rows).items()
        if count > 1
    }
    byte_mismatches = {
        identity
        for identity, finding in evidence.representatives
        if finding.code == "publication-byte-mismatch" and finding.severity == "failure"
    }

    def supports(identity: Hashable, finding: Finding) -> bool:
        claims = urls.get(identity)
        return (
            identity not in ambiguous
            and work.plan is not None
            and identity in work.plan.ids
            and identity in work.attempted
            and (claims is None or claims.supports(finding))
            and _supports_work(finding, results.get(identity), identity in byte_mismatches)
        )

    supported = tuple(
        (identity, finding)
        for identity, finding in evidence.representatives
        if supports(identity, finding)
    )
    represented = {(identity, finding.severity) for identity, finding in supported}
    valid = not (
        ambiguous or evidence.unsupported or len(supported) != len(evidence.representatives)
    ) and all(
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
    source: ReceiptSource,
    stages: tuple[tuple[ReportStage, Execution], ...],
    original: ReceiptSource,
) -> _WorkSupport:
    executions = dict(stages)
    scrutinised: set[Finding] = set()
    pairs: set[_Binding] = set()
    representatives: list[_Binding] = []
    guards: set[Finding] = set()
    valid = True
    occurrences = Counter(stage for stage, _ in source.work_findings)
    for stage, evidence in source.work_findings:
        work = source.authority if stage == "authority" else source.downstream
        qualified, supported, backed = _qualified_stage(work, evidence)
        valid &= backed
        scrutinised.update(row for _, row in evidence.representatives)
        scrutinised.update(row for row, _ in evidence.contributors)
        eligible = occurrences[stage] == 1
        valid &= eligible
        if eligible:
            pairs.update(qualified)
            representatives.extend(supported)
        for code in evidence.guards:
            guard = Finding(stage, "incomplete", code)
            scrutinised.add(guard)
            if (
                eligible
                and stage in executions
                and supports_url_guard(code, work, executions[stage], original.downstream)
            ):
                guards.add(guard)
            else:
                valid = False
    return _WorkSupport(
        frozenset(scrutinised), frozenset(pairs), tuple(representatives), frozenset(guards), valid
    )


def _completed_witnesses(
    source: ReceiptSource,
) -> set[tuple[PrefixWitness, Disposition, PrefixPartition]]:
    """Prove each contributing query locally; other partitions can change."""
    work, scope = source.authority, source.scope
    if work.plan is None or scope is None:
        return set()
    counts = Counter(key for key, _ in work.results)
    results = dict(work.results)
    witnesses = Counter(w.prefix for w in source.prefixes)
    required = Counter(scope.required_prefixes)
    occurrences = Counter(p.prefix for p in scope.partitions)
    parts = {p.prefix: p for p in scope.partitions}
    completed: set[tuple[PrefixWitness, Disposition, PrefixPartition]] = set()
    for witness in source.prefixes:
        key = witness.prefix
        if (
            key not in work.plan.ids
            or key not in work.attempted
            or not (counts[key] == witnesses[key] == required[key] == occurrences[key] == 1)
            or not results[key].evaluated
        ):
            continue
        try:
            # IP network equality ignores a changed cached broadcast bound.
            last_offset = (1 << (key.max_prefixlen - key.prefixlen)) - 1
            if key.broadcast_address != key.network_address + last_offset:
                continue
            if cover(parts[key], witness.cells) == witness:
                completed.add((witness, results[key], parts[key]))
        except ValueError:
            continue  # Incomplete coverage cannot support this side of a collision.
    return completed


def _surviving_collision(snapshot: ReportDraft) -> bool:
    original = snapshot._baseline.source
    current = snapshot.source
    retained = _completed_witnesses(original) & _completed_witnesses(current)
    return authority_collision(witness for witness, _, _ in retained)


def _attributed_feed_rows(snapshot: ReportDraft, pairs: frozenset[_Binding]) -> frozenset[_Binding]:
    """A surviving URL alone cannot substantiate another query's label or role."""
    witnesses = _completed_witnesses(snapshot.source) & _completed_witnesses(
        snapshot._baseline.source
    )
    roles = {
        (url, str(w.prefix), independent)
        for w, _, _ in witnesses
        for _, independent, url in w.references
    }
    labels = {(url, prefix) for url, prefix, _ in roles}
    managed = {url for url, _, independent in roles if not independent}
    delegated = {url for url, _, independent in roles if independent}
    retained: set[_Binding] = set()
    for key, row in pairs:
        if row.stage == "feeds":
            if row.code == DELEGATED_FEED_WARNING:
                if (key, row.prefix, True) not in roles:
                    continue
            elif row.prefix is not None and (key, row.prefix) not in labels:
                continue
            if row.code == "fetched-publication-requires-crlf" and key not in managed:
                continue
            if row.code == "lf-line-ending" and key not in delegated:
                continue
        retained.add((key, row))
    return frozenset(retained)


def _publication_labels(
    snapshot: ReportDraft, rows: list[Finding], contributors: frozenset[_Binding]
) -> list[Finding]:
    """Keep the comparison, but never infer its label from another registration."""
    if snapshot.mode != "publication" or not any(
        row.stage == "publication" and row.prefix is not None for row in rows
    ):
        return rows
    witnessed = {
        (url, str(witness.prefix))
        for witness, _, _ in _completed_witnesses(snapshot._baseline.source)
        & _completed_witnesses(snapshot.source)
        for _, independent, url in witness.references
        if not independent
    }
    # Multiple labels for one observation cannot become multiple failures.
    counts = Counter(
        (url, row.severity, row.code) for url, row in contributors if row.stage == "publication"
    )
    supported = {
        row
        for url, row in contributors
        if (url, row.prefix) in witnessed and counts[url, row.severity, row.code] == 1
    }
    return [
        replace(row, prefix=None)
        if row.stage == "publication" and row.prefix is not None and row not in supported
        else row
        for row in rows
    ]


def _requires_owner(row: Finding, snapshot: ReportDraft) -> bool:
    if row.stage not in {"authority", "feeds", "publication"} or row.severity not in {
        "warning",
        "failure",
    }:
        return False
    # Collision is corroborated across queries, and an empty publication
    # warning describes a justified skip rather than one URL.
    identity = row.stage, row.severity, row.code, row.prefix
    if identity == ("authority", "failure", REFERENCE_COLLISION, None):
        return False
    return not (
        identity == ("publication", "warning", NO_MANAGED, None)
        and snapshot.mode == "publication"
        and dict(snapshot.stages)["publication"].reason == StageReason.NO_MANAGED_URLS
    )


def _qualify_work(
    snapshot: ReportDraft, supplied_stages: tuple[tuple[ReportStage, Execution], ...]
) -> tuple[list[Finding], bool]:
    original = snapshot._baseline
    current = _work_support(snapshot.source, supplied_stages, original.source)
    before = (
        current
        if snapshot.source == original.source and supplied_stages == original.stages
        else _work_support(original.source, original.stages, original.source)
    )
    # Omitting a binding cannot exempt its finding from scrutiny. Intersect
    # contributors before redaction; a stage guard is a separate proof.
    surviving = before.contributors & current.contributors
    if snapshot.mode == "audit":
        surviving = _attributed_feed_rows(snapshot, surviving)
    accepted = {row for _, row in surviving} | (current.guards & before.guards)
    rejected = set(before.scrutinised | current.scrutinised) - accepted
    if original.source.scope is not None:
        rejected.update(
            row
            for row in snapshot.findings
            if row not in accepted and _requires_owner(row, snapshot)
        )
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
        if key[0] in compacted and key not in found and finding not in original.findings
    )
    return _publication_labels(snapshot, rows, surviving), valid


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


def _routing_replaced(snapshot: ReportDraft) -> bool:
    before, after = snapshot._baseline.source, snapshot.source
    return snapshot.mode == "audit" and (
        after.reset_since(before, "bgp")
        or before.bgp != after.bgp
        or before.observed != after.observed
    )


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
    if dict(snapshot._baseline.stages)["bgp"].reason in {
        StageReason.INVALID_INPUT,
        StageReason.UNREADABLE_INPUT,
    }:
        # These skips belong to an admission refusal, not to a lookup.
        return snapshot, snapshot.source == snapshot._baseline.source
    if _routing_replaced(snapshot):
        # Observations and their dependent skips belong to the same lookup.
        # Neither can be imported from a later query on this collector.
        unknown = Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0))
        stages = dict(snapshot.stages)
        stages["bgp"] = stages["rpki"] = unknown
        retained = tuple(f for f in snapshot.findings if f.stage not in {"bgp", "rpki"})
        return replace(
            snapshot, stages=tuple(stages.items()), findings=retained, observations=None
        ), False
    if source.reset_since(snapshot._baseline.source, "rpki"):
        source = replace(
            source,
            rpki=IdentityEvidence(None, frozenset(), ()),
            route_contributors=(),
            route_diagnoses=(),
        )
        snapshot = replace(
            snapshot,
            source=source,
            findings=tuple(f for f in snapshot.findings if f.stage != "rpki"),
        )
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
        # Intersecting conclusive results can drop new or repeated result
        # keys. That does not turn those keys back into pending lookups.
        disputed = {key for key, _ in source.rpki.results} - dict(work.results).keys()
        diagnoses = original.surviving_diagnoses(diagnoses)
        for key in disputed:
            diagnoses.pop(key, None)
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


def _qualify_additions(snapshot: ReportDraft) -> tuple[ReportDraft, bool]:
    """Filter before interpreting verdicts, compaction markers or contributor records."""
    original = frozenset(snapshot._baseline.findings)
    original_input = dict(snapshot._baseline.stages)["input"]
    evidence = snapshot.source.input
    input_intact = (
        dict(snapshot.stages)["input"] == original_input
        and evidence == snapshot._baseline.source.input
    )
    evaluated = (
        input_intact
        and original_input.work.evaluated == 1
        and len(evidence.results) == 1
        and evidence.results[0][0] in evidence.attempted
    )
    rows: list[Finding] = []
    # Collector snapshots are bounded. Limit detached edits before hashing
    # arbitrary rows; normal duplicates still count once at wire fitting.
    if len(snapshot.findings) > len(snapshot._baseline.findings) + MAX_DRAFT_ADDITIONS:
        raise ValueError("excessive draft findings")
    for row in snapshot.findings:
        # Only finalisation knows whether receipts could be issued.
        if (
            len(row.stage) > 16
            or len(row.severity) > 16
            or len(row.code) > 63
            or row.code == RECEIPTS_UNAVAILABLE
            or (row.prefix is not None and len(row.prefix) > 43)
        ):
            continue
        if (row in original and (row.stage != "input" or input_intact)) or (
            evaluated
            and row.stage == "input"
            and row.severity == "warning"
            and row.prefix is None
            and row.code in INPUT_ADVISORIES
        ):
            rows.append(row)
    intact = len(rows) == len(snapshot.findings) and original.issubset(rows)
    return replace(snapshot, findings=tuple(rows)), intact


def _common_progress(
    view: Execution, before: IdentityEvidence, after: IdentityEvidence, same_epoch: bool
) -> Execution:
    """Intersect attempted identities before counting unique matching results."""
    if not same_epoch and view.reason == StageReason.AUTHORITY_BLOCKED:
        return Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0))
    if not same_epoch and view.reason in {
        StageReason.NO_MANAGED_URLS,
        StageReason.NO_SELECTED_URLS,
    }:
        return Execution(StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, Work(None, 0, 0))
    if not view.work.expected or before.plan is None:
        return view
    attempted: frozenset[Hashable] = frozenset()
    if same_epoch and after.plan is not None:
        attempted = before.plan.ids & after.plan.ids & before.attempted & after.attempted
    occurrences = Counter(key for key, _ in after.results)
    results = dict(after.results)
    evaluated = sum(
        key in attempted and occurrences[key] == 1 and results[key] == result
        for key, result in before.results
    )
    work = Work(view.work.expected, len(attempted), evaluated)
    if work == view.work or not view.work.attempted:
        return view
    if view.state == StageState.SUPERSEDED or view.reason == StageReason.WORK_SCOPE_MISMATCH:
        return replace(view, work=work)
    return Execution(StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, work)


def _corroborate_urls(snapshot: ReportDraft) -> tuple[ReportDraft, bool]:
    """Bound counts and contributors before receipt loss can hide an invalid plan."""
    original = snapshot._baseline
    source = original.source
    baseline = source.downstream
    if source.scope is None or baseline.plan is None:
        return snapshot, True

    # Reconstruct the original permission to fetch, not the current set of
    # cells. Losing a witness later does not erase an independent comparison.
    publication = snapshot.mode == "publication"
    stage: ReportStage = "publication" if publication else "feeds"
    stages = dict(snapshot.stages)
    authority = stages["authority"]
    allowed: set[Hashable] = {
        url
        for witness, _, _ in _completed_witnesses(source)
        for _, delegated, url in witness.references
        if not publication or not delegated
    }
    if original.bound_urls is None:
        # A later scope cannot adopt unscoped diagnoses, even those without
        # contributor IDs. No comparison from that plan was authorised.
        allowed.clear()
        snapshot = replace(
            snapshot, findings=tuple(row for row in snapshot.findings if row.stage != stage)
        )
    elif original.source_intact:
        allowed.intersection_update(original.bound_urls)
    else:
        # A damaged witness label can be lost on detachment. The collector's
        # role binding survives for diagnostics only, never for receipts.
        allowed = set(original.bound_urls)
    if publication and (
        (authority.state != StageState.COMPLETE and authority.reason != StageReason.WORK_UNFINISHED)
        or any(result == Disposition.FAILURE for _, result in source.authority.results)
        or any(row.stage == "authority" and row.severity == "failure" for row in original.findings)
    ):
        allowed.clear()
    if baseline.plan.ids == allowed:
        return snapshot, True

    work = snapshot.source.downstream
    bounded = replace(
        work,
        attempted=work.attempted.intersection(allowed),
        results=tuple(pair for pair in work.results if pair[0] in allowed),
    )
    progress = _common_progress(stages[stage], baseline, bounded, True)
    if progress.state == StageState.COMPLETE:
        progress = Execution(StageState.INCOMPLETE, StageReason.WORK_UNFINISHED, progress.work)
    stages[stage] = progress
    return replace(
        snapshot, stages=tuple(stages.items()), source=replace(snapshot.source, downstream=bounded)
    ), False


def _reconcile_discovery(snapshot: ReportDraft) -> ReportDraft:
    """A detached edit cannot invent scope or carry work across a reset."""
    original = snapshot._baseline
    before, after = original.source, snapshot.source
    stages = dict(snapshot.stages)
    recorded = dict(original.stages)
    downstream: ReportStage = "feeds" if snapshot.mode == "audit" else "publication"
    same_registry = before.generation == after.generation and not after.reset_since(
        before, "authority"
    )
    same_sweep = same_registry and not after.reset_since(before, downstream)
    # A withdrawn cell invalidates the receipt and its attribution, not a
    # separately recorded HTTP comparison or historical query disposition.
    authority = _common_progress(
        recorded["authority"], before.authority, after.authority, same_registry
    )
    stages["authority"] = authority
    discovery = original.discovery
    rows = snapshot.findings
    if not same_registry:
        rows = tuple(row for row in rows if row.stage != "authority")
    if authority != recorded["authority"] and discovery is not None:
        # A partial audit may keep selections witnessed by surviving queries.
        # Publication requires the complete authority decision, even on stop.
        witnesses = (
            _completed_witnesses(before) & _completed_witnesses(after) if same_registry else set()
        )
        refs = {url for witness, _, _ in witnesses for _, _, url in witness.references}
        if downstream == "feeds" and refs:
            managed = {
                url
                for witness, _, _ in witnesses
                for _, independent, url in witness.references
                if not independent
            }
            discovery = DiscoveryCounts(len(refs), len(managed))
            after = replace(
                after,
                downstream=replace(
                    after.downstream, attempted=after.downstream.attempted.intersection(refs)
                ),
            )
        else:
            discovery = None
            same_sweep = False
    if not same_sweep:
        rows = tuple(row for row in rows if row.stage != downstream)
    stale = downstream == "publication" and stages["currency"].state == StageState.SUPERSEDED
    if stale and not same_sweep:
        # The stop survives a reset, not the abandoned sweep's URL plan.
        stages[downstream] = Execution(
            StageState.SKIPPED, StageReason.STALE_REVISION, Work(None, 0, 0)
        )
    elif discovery is None and original.discovery is not None:
        stages[downstream] = Execution(
            StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0)
        )
    else:
        progress = _common_progress(
            recorded[downstream], before.downstream, after.downstream, same_sweep
        )
        if discovery is not None and discovery != original.discovery:
            work = replace(progress.work, expected=discovery.selected_urls)
            reason = (
                StageReason.WORK_UNFINISHED
                if work.expected == work.evaluated
                else StageReason.WORK_INCOMPLETE
            )
            progress = Execution(StageState.INCOMPLETE, reason, work)
        stages[downstream] = progress
    return replace(
        snapshot, stages=tuple(stages.items()), findings=rows, discovery=discovery, source=after
    )


def _check_upstream_skips(snapshot: ReportDraft, rows: list[Finding]) -> ReportDraft:
    """Removing the only explanation for a skip leaves the stage unstarted."""
    stages = dict(snapshot.stages)
    unknown = Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0))
    refusal = {StageReason.INVALID_INPUT, StageReason.UNREADABLE_INPUT}
    if stages["authority"].reason in refusal and not any(
        f.stage == "input" and f.severity in {"failure", "incomplete"} for f in rows
    ):
        stages = dict.fromkeys(stages, unknown)
        rows[:] = [f for f in rows if f.stage != "input"]
    elif snapshot.mode == "audit":
        bgp = [f for f in rows if f.stage == "bgp"]
        reason = stages["rpki"].reason
        reset = snapshot.source.reset_since(snapshot._baseline.source, "rpki")
        if reason == StageReason.NO_OBSERVED_ROUTES and (
            reset or not any(f.code in {EMPTY_BGP, FINDING_LIMIT} for f in bgp)
        ):
            stages["rpki"] = replace(unknown, reason=StageReason.WORK_SCOPE_MISMATCH)
        elif reason == StageReason.BGP_UNAVAILABLE and (
            reset
            or not any(
                f.severity == "incomplete"
                and f.code not in {FINDING_LIMIT, SIZE_LIMIT, RECEIPTS_UNAVAILABLE}
                for f in bgp
            )
        ):
            stages["rpki"] = unknown
    return replace(snapshot, stages=tuple(stages.items()))


def _check_skip_support(snapshot: ReportDraft, rows: list[Finding]) -> ReportDraft:
    """Do not restore a deleted prerequisite to make a zero-work skip fit."""
    snapshot = _check_upstream_skips(snapshot, rows)
    discovery = snapshot.discovery
    if discovery is None:
        return snapshot
    stages = dict(snapshot.stages)
    downstream: ReportStage = "feeds" if snapshot.mode == "audit" else "publication"
    stale = downstream == "publication" and stages["currency"].state == StageState.SUPERSEDED
    authority = [f for f in rows if f.stage == "authority"]
    failure = any(f.severity == "failure" for f in authority)
    unexplained_empty = not discovery.selected_urls and not any(
        f.code in {OWNED_UNDISCOVERABLE, FINDING_LIMIT} for f in authority
    )
    if not failure and unexplained_empty:
        stages["authority"] = Execution(
            StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, stages["authority"].work
        )
        discovery = None
        stages[downstream] = (
            Execution(StageState.SKIPPED, StageReason.STALE_REVISION, Work(None, 0, 0))
            if stale
            else Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0))
        )
        rows[:] = [row for row in rows if row.stage != downstream]
    elif (
        downstream == "publication"
        and not failure
        and stages[downstream].reason in {StageReason.AUTHORITY_BLOCKED, StageReason.WORK_UNKNOWN}
        and (
            stages["authority"].state == StageState.COMPLETE
            or stages["authority"].reason == StageReason.WORK_UNFINISHED
        )
    ):
        # A missing failure no longer licenses a skip. No fetch is implied.
        stages[downstream] = Execution(
            StageState.INCOMPLETE,
            StageReason.WORK_SCOPE_MISMATCH,
            Work(discovery.managed_urls or None, 0, 0),
        )
    elif stages[downstream].reason == StageReason.NO_MANAGED_URLS and not any(
        f.stage == downstream and f.code in {NO_MANAGED, FINDING_LIMIT} for f in rows
    ):
        stages[downstream] = Execution(
            StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, Work(None, 0, 0)
        )
    return replace(snapshot, stages=tuple(stages.items()), discovery=discovery)


def _reconcile_draft(snapshot: ReportDraft) -> ReportDraft:
    """Restore only a real currency stop before reconciling its dependent progress."""
    original = snapshot._baseline
    # Public scalars never establish work. Restore the prerequisite structure
    # and confirmed stop, but never a withdrawn diagnosis. Positive route
    # counts have their own verifier which must see any scalar disagreement.
    stages = dict(original.stages)
    if original.observations is not None and original.observations.prefixes:
        work = stages["rpki"].work
        if work != dict(snapshot.stages)["rpki"].work:
            reason = (
                StageReason.WORK_ID_UNKNOWN if work.attempted else StageReason.WORK_SCOPE_MISMATCH
            )
            stages["rpki"] = Execution(StageState.INCOMPLETE, reason, work)
    stop = tuple(f for f in original.findings if f.severity == "superseded")
    return _reconcile_discovery(
        replace(snapshot, stages=tuple(stages.items()), findings=(*stop, *snapshot.findings))
    )


def _parent_stop(snapshot: ReportDraft) -> bool:
    stages = dict(snapshot.stages)
    return (
        snapshot.mode == "publication"
        and stages["currency"].state == StageState.SUPERSEDED
        and stages["input"].work == Work(None, 0, 0)
    )


def _unbound_source(snapshot: ReportDraft) -> FinalReport:
    """No dependent work can be claimed without the original input binding."""
    original = snapshot._baseline
    unknown = Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0))
    stages = dict.fromkeys(STAGES[snapshot.mode], unknown)
    rows = [f for f in original.findings if f.severity == "superseded"]
    if rows:
        recorded = dict(original.stages)
        if recorded["input"].work.expected is None:
            raise ValueError("invalid pre-input supersession")
        # A confirmed stop after admission is historical, not evidence for
        # recovery. v4 reserves an unknown input here for the parent-only stop.
        stages["input"] = recorded["input"]
        stages["currency"] = recorded["currency"]
        stale = Execution(StageState.SKIPPED, StageReason.STALE_REVISION, Work(None, 0, 0))
        stages["authority"] = stages["publication"] = stale
    stripped = replace(
        snapshot,
        stages=tuple(stages.items()),
        findings=tuple(rows),
        discovery=None,
        observations=None,
    )
    return _without_receipts(stripped, rows)


def _terminal_rows(snapshot: ReportDraft, rows: list[Finding]) -> tuple[list[Finding], bool]:
    # An interrupted lookup cannot assert an empty snapshot. A currency
    # stop precludes ordinary publication verdicts in the v4 receiver.
    if snapshot.mode == "audit":
        if snapshot.observations is not None and not snapshot.observations.prefixes:
            return rows, True
        retained = [row for row in rows if row.code != EMPTY_BGP]
    elif dict(snapshot.stages)["currency"].state == StageState.SUPERSEDED:
        retained = [row for row in rows if row.stage != "publication"]
    else:
        return rows, True
    return retained, len(retained) == len(rows)


def _check_structure(snapshot: ReportDraft) -> None:
    expected = STAGES[snapshot.mode]
    if len(snapshot.stages) != len(expected) or {stage for stage, _ in snapshot.stages} != set(
        expected
    ):
        raise ValueError("invalid report stages")
    if _parent_stop(snapshot):
        # The parent confirms currency before explicitly skipping authority.
        # Never serialise the intermediate state or restore a withdrawn skip.
        stale = Execution(StageState.SKIPPED, StageReason.STALE_REVISION, Work(None, 0, 0))
        stages = dict(snapshot.stages)
        if stages["authority"] != stale or stages["publication"] != stale:
            raise ValueError("invalid pre-input supersession")
    if not _routing_replaced(snapshot):
        _check_observations(replace(snapshot, stages=snapshot._baseline.stages))


def finalise_report(snapshot: ReportDraft) -> FinalReport:
    """Project and fit one detached draft; only the fitted value has a verdict."""
    original = snapshot._baseline
    if (snapshot.mode, snapshot.revision) != original.identity:
        raise ValueError("invalid report identity")
    if (
        (not original.source_intact and original.source.authority.plan is None)
        or snapshot.source.identity != original.identity
        or snapshot.source.collector is not original.source.collector
        or snapshot.source.input != original.source.input
        or snapshot.source.currency != original.source.currency
        or snapshot.source.reset_since(original.source, "input")
        or snapshot.source.reset_since(original.source, "currency")
    ):
        return _unbound_source(snapshot)
    _check_structure(snapshot)
    try:
        source, source_intact = snapshot.source.detached()
    except ValueError:
        # A mutated address may no longer fit its IP family. Qualify the
        # remaining draft as-is: restoring the baseline could revive lost work.
        source, source_intact = snapshot.source, False
    if source_intact:
        snapshot = replace(snapshot, source=source)
    supplied_stages = snapshot.stages
    snapshot, findings_intact = _qualify_additions(snapshot)
    intact = source_intact and findings_intact and original.matches(snapshot)
    if not intact:
        snapshot = _reconcile_draft(snapshot)
    snapshot, admitted = _corroborate_urls(snapshot)
    intact &= admitted
    snapshot, routes_match = _route_execution(snapshot)
    rows, supported = _qualify_work(snapshot, supplied_stages)
    rows, compatible = _terminal_rows(snapshot, rows)
    supported &= compatible
    # Recheck withdrawn prerequisites. Unsupported metadata alone does
    # not undo an independently recorded denial of publication.
    if not intact or (not supported and set(snapshot.findings).difference(rows)):
        snapshot = _check_skip_support(snapshot, rows)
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
        return _without_receipts(snapshot, rows)
    return _fit_report(snapshot, rows, receipts, encoded_receipts)


def _without_receipts(snapshot: ReportDraft, rows: list[Finding]) -> FinalReport:
    if _parent_stop(snapshot):
        # The trusted parent's pre-input stop permits only an empty receipt,
        # never a missing-receipt diagnostic on skipped work.
        raise ValueError("invalid pre-input supersession")
    _mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)
    return _fit_report(snapshot, rows, None, None)
