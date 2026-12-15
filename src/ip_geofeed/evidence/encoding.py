"""Canonical, bounded packed-v1 encoding for public receipts."""

import json
from base64 import b64decode, b64encode
from binascii import Error
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import IdentityEvidence
from ip_geofeed.domain.networks import Network, net_key, public_ip
from ip_geofeed.domain.obligations import cover
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    FINDING_LIMIT,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    REPORT_EXIT,
    REPORT_VERSION,
    SEVERITY,
    SIZE_LIMIT,
    DiscoveryCounts,
    Execution,
    Finding,
    ReportDraft,
    ReportMode,
    ReportOutcome,
    ReportStage,
    StageState,
    WorkFindings,
    authority_collision,
    supports_url_guard,
)
from ip_geofeed.domain.retention import RECEIPTS_UNAVAILABLE, REFERENCE_COLLISION, discard_optional
from ip_geofeed.evidence.receipts import (
    MAX_GROUPS,
    MAX_PARTITIONS,
    MAX_PREFIXES,
    MAX_RECORDS,
    Disposition,
    GroupSelection,
    Receipts,
)

RUN_BINDING_RESERVE = 65
EMPTY_SHA256 = sha256(b"").hexdigest()
_ALPHABET = frozenset("0123456789abcdef")
_ENCODING = "packed-v1"
_FIELDS = {
    "encoding",
    "generation",
    "authority",
    "selections",
    "groups",
    "absent_sha256",
    "observed_sha256",
    "rpki_sha256",
}


def prefix_commitment(prefixes: Iterable[Network]) -> str:
    """Hash distinct public prefix identities in canonical numeric order."""
    digest = sha256()
    for prefix in sorted(set(prefixes), key=net_key):
        if not public_ip(str(prefix.network_address)) or not public_ip(
            str(prefix.broadcast_address)
        ):
            raise ValueError("non-public routing identity")
        digest.update(str(prefix).encode("ascii") + b"\n")
    return digest.hexdigest()


def absence_commitment(partitions: Iterable[tuple[int, int]]) -> str:
    """Commit the sorted complete policy partitions with no selected reference."""
    digest = sha256()
    for prefix, partition in sorted(set(partitions)):
        digest.update(pack("!HH", prefix, partition))
    return digest.hexdigest()


def _base64(raw: bytes) -> str:
    return b64encode(raw).decode("ascii")


def _unbase64(field: object, limit: int) -> bytes:
    if not isinstance(field, str) or len(field) > 4 * ((limit + 2) // 3) or not field.isascii():
        raise ValueError("invalid receipt field")
    try:
        raw = b64decode(field, validate=True)
    except Error:
        raise ValueError("invalid receipt encoding") from None
    if len(raw) > limit or _base64(raw) != field:
        raise ValueError("noncanonical receipt encoding")
    return raw


def _selection(row: GroupSelection) -> int:
    if (
        type(row.prefix) is not int
        or not 0 <= row.prefix < MAX_PREFIXES
        or type(row.partition) is not int
        or not 0 <= row.partition < MAX_PARTITIONS
        or type(row.group) is not int
        or not 0 <= row.group < MAX_GROUPS
        or type(row.delegated) is not bool
    ):
        raise ValueError("selection record out of range")
    return row.prefix << 22 | row.partition << 13 | row.group << 1 | int(row.delegated)


def _coordinates(value: int) -> GroupSelection:
    return GroupSelection(value >> 22, (value >> 13) & 511, (value >> 1) & 4095, bool(value & 1))


def _ordered_incidence(rows: tuple[GroupSelection, ...], states: tuple[Disposition, ...]) -> bool:
    incidence: list[list[tuple[int, int, bool]]] = [[] for _ in states]
    for row in rows:
        if row.group >= len(states):
            return False
        incidence[row.group].append((row.prefix, row.partition, row.delegated))
    order = list(zip(incidence, states, strict=True))
    return all(incidence) and order == sorted(order)


def _digest(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= _ALPHABET:
        raise ValueError("invalid receipt commitment")
    return value


def encode_receipts(receipts: Receipts) -> dict[str, object]:
    """Encode already projected public evidence with no private input fields."""
    states = receipts.groups
    return {
        "encoding": _ENCODING,
        "generation": receipts.generation,
        "authority": _base64(bytes(receipts.authority)),
        "selections": _base64(b"".join(pack("!I", _selection(row)) for row in receipts.selections)),
        "groups": _base64(
            bytes(
                high << 4 | (states[i + 1] if i + 1 < len(states) else 0)
                for i, high in enumerate(states)
                if i % 2 == 0
            )
        ),
        "absent_sha256": receipts.absent_sha256,
        "observed_sha256": receipts.observed_sha256,
        "rpki_sha256": receipts.rpki_sha256,
    }


def decode_receipts(value: object, count: int) -> Receipts:
    """Check exact lengths, ordering, bounds, padding and all integer codes."""
    fields = object_fields(value)
    if (
        fields.keys() != _FIELDS
        or fields["encoding"] != _ENCODING
        or type(count) is not int
        or not 0 <= count <= MAX_GROUPS
    ):
        raise ValueError("unknown receipt encoding")
    generation = fields["generation"]
    if type(generation) is not int or not 0 <= generation <= 2**32 - 1:
        raise ValueError("invalid generation")
    authority = tuple(Disposition(item) for item in _unbase64(fields["authority"], MAX_PREFIXES))
    if Disposition.EXCLUDED in authority:
        raise ValueError("invalid authority disposition")
    packed = _unbase64(fields["selections"], 4 * MAX_RECORDS)
    if len(packed) % 4:
        raise ValueError("truncated selection record")
    encoded = tuple(int.from_bytes(packed[i : i + 4]) for i in range(0, len(packed), 4))
    selected = tuple(_coordinates(word) for word in encoded)
    if encoded != tuple(sorted(set(encoded))) or any(
        row.prefix >= len(authority) or row.partition >= MAX_PARTITIONS for row in selected
    ):
        raise ValueError("invalid selection records")
    group_bytes = _unbase64(fields["groups"], MAX_GROUPS // 2)
    if len(group_bytes) != (count + 1) // 2 or (count % 2 and group_bytes[-1] & 15):
        raise ValueError("invalid group states")
    groups = tuple(
        Disposition(group_bytes[i // 2] & 15 if i % 2 else group_bytes[i // 2] >> 4)
        for i in range(count)
    )
    if not _ordered_incidence(selected, groups):
        raise ValueError("noncanonical or orphaned groups")
    observed, rpki = fields["observed_sha256"], fields["rpki_sha256"]
    return Receipts(
        generation,
        authority,
        selected,
        groups,
        _digest(fields["absent_sha256"]),
        None if observed is None else _digest(observed),
        None if rpki is None else _digest(rpki),
    )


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
    observed = rpki = None
    if source.observed is not None:
        observed = prefix_commitment(source.observed)
        route_ids: set[Network] = set()
        for route, _ in source.rpki.results:
            if route not in source.observed:
                raise ValueError("unobserved route identity")
        # Intersect the reference set with actual conclusive receipt keys,
        # never with the plan or the count of attempted requests.
        actual = dict(source.rpki.results)
        route_ids.update(route for route in source.observed if route in actual)
        rpki = prefix_commitment(route_ids)
    return observed, rpki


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


def _qualified_stage(
    work: IdentityEvidence, evidence: WorkFindings
) -> tuple[set[Finding], set[Finding], tuple[Finding, ...], bool]:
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
    rejected: set[Finding] = set()
    qualified = {finding for _, finding in supported}
    for finding, contributors in evidence.contributors:
        good = sum(supports(identity, finding) for identity in contributors)
        valid &= good == len(contributors)
        if good:
            qualified.add(finding)
        elif finding not in qualified:
            rejected.add(finding)
    return rejected, qualified, tuple(finding for _, finding in supported), valid


def _qualify_work(snapshot: ReportDraft) -> tuple[list[Finding], bool]:
    valid = True
    rejected: set[Finding] = set()
    representatives: dict[tuple[ReportStage, str], Finding] = {}
    stages = dict(snapshot.stages)
    for stage, evidence in snapshot.source.work_findings:
        work = snapshot.source.authority if stage == "authority" else snapshot.source.downstream
        invalid, qualified, supported, backed = _qualified_stage(work, evidence)
        valid &= backed
        guards: set[Finding] = set()
        invalid_guards: set[Finding] = set()
        for code in evidence.guards:
            row = Finding(stage, "incomplete", code)
            (guards if supports_url_guard(code, work, stages[stage]) else invalid_guards).add(row)
        # Public deduplication can merge a guard and a work diagnostic.
        # A bad contributor poisons receipts, not another contributor's proof.
        valid &= not invalid_guards
        rejected.update((invalid - guards) | (invalid_guards - qualified))
        for finding in supported:
            representatives.setdefault((stage, finding.severity), finding)
    if snapshot.source.scope is not None:
        collision = Finding("authority", "failure", REFERENCE_COLLISION)
        if authority_collision(snapshot.source.prefixes) != (collision in snapshot.findings):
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
    _check_observations(snapshot)
    rows, supported = _qualify_work(snapshot)
    try:
        receipts = _project_receipts(snapshot, rows) if supported else None
        encoded_receipts = encode_receipts(receipts) if receipts is not None else None
    except ValueError:
        receipts = None
        encoded_receipts = None
    if receipts is None:
        _mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)
    return _fit_report(snapshot, rows, receipts, encoded_receipts)
