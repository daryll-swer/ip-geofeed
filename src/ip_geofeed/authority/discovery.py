"""Select the most specific corroborated publication in each authority cell."""

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Final

from ip_geofeed.authority.authorisation import supporting_route
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration, merge_reference
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Network, Span, net_key
from ip_geofeed.domain.obligations import CellWitness, PrefixPartition, cover, partition_scope
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import MAX_SELECTIONS, Report
from ip_geofeed.geofeed.parser import Feed
from ip_geofeed.networking.deadlines import Deadline, FetchError

_STAGE: Final = "authority"

type _Observations = Callable[[], tuple[Network, ...] | None]


@dataclass(frozen=True)
class Selection:
    """The selected reference for one cell of a candidate prefix."""

    prefix: Network
    cell: Span
    registration: Span
    url: str = field(repr=False)
    delegated: bool

    def witness(self) -> tuple[Network, CellWitness]:
        """Retain the exact cell used for downstream delegated checks."""
        return self.prefix, CellWitness(self.cell, self.delegated, self.url, self.registration)


@dataclass(frozen=True)
class Discovery:
    """Corroborated selections, with URLs kept out of reports and logs."""

    selected: tuple[Selection, ...]

    @property
    def urls(self) -> set[str]:
        """Return distinct selected URL work, including delegated references."""
        return {choice.url for choice in self.selected}

    @property
    def managed(self) -> set[str]:
        """Return the URLs whose publications this repository manages."""
        return {choice.url for choice in self.selected if not choice.delegated}


def partition(area: Span, boundaries: list[Span]) -> list[Span]:
    """Split an inclusive range without gaps at overlapping registration boundaries."""
    edges = {area.first, area.last + 1}
    for bound in boundaries:
        if area.overlaps(bound):
            edges.update((max(area.first, bound.first), min(area.last, bound.last) + 1))
    return [Span(area.version, lo, hi - 1) for lo, hi in pairwise(sorted(edges))]


def _registry_layers(spans: Iterable[Span], cell: Span) -> list[Span]:
    layers = sorted(
        (span for span in spans if span.covers(cell)),
        key=lambda span: (span.last - span.first, span.first),
    )
    if not layers or any(not larger.covers(smaller) for smaller, larger in pairwise(layers)):
        raise FetchError("ambiguous-registry-boundaries")
    return layers


@dataclass
class _PrefixDiscovery:
    prefix: Network
    own_registrant: str
    evidence: Evidence
    deadline: Deadline
    report: Report
    observations: _Observations
    references: dict[Span, tuple[Registration, str | None]] = field(default_factory=dict)
    leases: dict[Span, str] = field(default_factory=dict)
    cells: list[CellWitness] = field(default_factory=list)
    disposition: Disposition = Disposition.COMPLETE

    def _reference(
        self, span: Span, primary: Registration, records: list[Registration]
    ) -> tuple[Registration, str | None]:
        if span not in self.references:
            reg = (
                primary if primary.span == span else self.evidence.corroborate(span, self.deadline)
            )
            self.references[span] = (reg, merge_reference(reg, records, self.evidence.transport))
        return self.references[span]

    def _authorised(self, reg: Registration, delegated: Span | None) -> bool:
        if not reg.registrant:
            raise FetchError("missing-network-registrant")
        if delegated or reg.registrant == self.own_registrant:
            return True
        span = reg.span
        if not span.covers(Span.of(self.prefix)):
            self.report.add(_STAGE, "failure", "lease-does-not-cover-row", self.prefix)
            self.disposition = Disposition.FAILURE
            return False
        if span not in self.leases:
            self.leases[span] = supporting_route(
                self.prefix, span, self.observations(), self.evidence, self.deadline
            )
        lease = self.leases[span]
        if lease not in {"valid", "irr"}:
            self.report.add(_STAGE, "failure", "lease-" + lease, self.prefix)
            self.disposition = Disposition.FAILURE
            return False
        if lease == "irr":
            self.report.add(_STAGE, "info", "lease-supported-by-apnic-irr", self.prefix)
        return True

    def _missing_reference(self, delegated: Span | None, *, leased: bool) -> None:
        if delegated:
            self.report.add(_STAGE, "failure", "delegated-reference-missing", self.prefix)
            self.disposition = Disposition.FAILURE
        elif leased:
            self.report.add(_STAGE, "failure", "leased-reference-missing", self.prefix)
            self.disposition = Disposition.FAILURE
        else:
            self.report.add(_STAGE, "warning", "owned-reference-undiscoverable", self.prefix)
            if self.disposition == Disposition.COMPLETE:
                self.disposition = Disposition.WARNING

    def _selection(
        self, cell: Span, delegated: Span | None, reg: Registration, ref: str
    ) -> Selection | None:
        if delegated and not delegated.covers(reg.span):
            self.report.add(
                _STAGE, "failure", "delegation-inherits-external-reference", self.prefix
            )
            self.disposition = Disposition.FAILURE
            return None
        if reg.missing_media:
            self.report.add(_STAGE, "warning", "rdap-geofeed-media-type-missing", self.prefix)
            if self.disposition == Disposition.COMPLETE:
                self.disposition = Disposition.WARNING
        if not reg.urls:
            self.report.add(_STAGE, "info", "plaintext-whois-url-binding", self.prefix)
        return Selection(self.prefix, cell, reg.span, ref, delegated is not None)

    def _cell(
        self,
        cell: Span,
        delegated: Span | None,
        primary: Registration,
        by_span: dict[Span, list[Registration]],
    ) -> Selection | None:
        layers = _registry_layers(by_span, cell)
        leased = False
        for index, span in enumerate(layers):
            reg, ref = self._reference(span, primary, by_span[span])
            if index == 0:
                if not self._authorised(reg, delegated):
                    return None
                # Inheriting a covering reference does not change this cell's ownership.
                leased = reg.registrant != self.own_registrant
            if ref is not None:
                return self._selection(cell, delegated, reg, ref)
        self._missing_reference(delegated, leased=leased)
        return None

    def selections(self, delegated_spans: list[Span], *, explicit_row: bool) -> Iterator[Selection]:
        self.deadline.remaining()
        area = Span.of(self.prefix)
        if explicit_row and any(span.covers(area) for span in delegated_spans):
            self.report.add(
                _STAGE, "failure", "explicit-row-in-independent-delegation", self.prefix
            )
            self.disposition = Disposition.FAILURE
        records, primary = self.evidence.ranges(self.prefix, self.deadline)
        by_span: dict[Span, list[Registration]] = {}
        for record in records:
            by_span.setdefault(record.span, []).append(record)
        for cell in partition(area, list(by_span) + delegated_spans):
            self.deadline.remaining()
            delegated = next((span for span in delegated_spans if span.covers(cell)), None)
            selected = self._cell(cell, delegated, primary, by_span)
            self.cells.append(
                selected.witness()[1]
                if selected is not None
                else CellWitness(cell, delegated is not None, None)
            )
            if selected is not None:
                yield selected


def _prefix_selections(
    row: _PrefixDiscovery, delegated_spans: list[Span], slots: int, *, explicit_row: bool
) -> set[Selection]:
    choices: set[Selection] = set()
    for choice in row.selections(delegated_spans, explicit_row=explicit_row):
        choices.add(choice)
        if len(choices) > slots:
            raise FetchError("registry-selection-limit")
    return choices


def _candidate_prefixes(required: frozenset[Network]) -> tuple[Network, ...]:
    return tuple(sorted(required, key=net_key))


def _commit(
    row: _PrefixDiscovery,
    partition: PrefixPartition,
    choices: set[Selection],
    selected: set[Selection],
) -> None:
    try:
        witness = cover(partition, row.cells)
        row.report.record_prefix(witness, row.disposition)
    except ValueError:
        row.report.add(_STAGE, "incomplete", "registry-cell-coverage-mismatch", row.prefix)
    else:
        selected.update(choices)


def discover(
    feed: Feed,
    policy: Policy,
    evidence: Evidence,
    deadline: Deadline,
    report: Report,
    observations: _Observations,
    *,
    required: frozenset[Network] | None,
) -> Discovery:
    """Select references and report authority, consulting routes only for third-party leases."""
    report.add(_STAGE, "info", "geofeed-signature-not-verified")
    if required is None:
        report.add(_STAGE, "incomplete", "registry-query-count-limit")
        return Discovery(())
    prefixes = _candidate_prefixes(required)
    scope = partition_scope(frozenset(feed.rows), frozenset(policy.delegations))
    if not report.plan_authority(required, prefixes, scope=scope):
        report.add(_STAGE, "incomplete", "authority-plan-scope-mismatch")
        return Discovery(())
    try:
        own_registrant = evidence.as_registrant(deadline)
    except (FetchError, OSError) as exc:
        code = exc.code if isinstance(exc, FetchError) else "network-io-unavailable"
        report.add(_STAGE, "incomplete", code)
        return Discovery(())
    selected: set[Selection] = set()
    partitions = {part.prefix: part for part in scope.partitions}
    delegated_spans = [Span.of(prefix) for prefix in policy.delegations]
    for prefix in prefixes:
        if deadline.clock.now() >= deadline.end:
            break
        report.attempt(_STAGE, prefix)
        row = _PrefixDiscovery(prefix, own_registrant, evidence, deadline, report, observations)
        try:
            choices = _prefix_selections(
                row,
                delegated_spans,
                MAX_SELECTIONS - len(selected),
                explicit_row=prefix in feed.rows,
            )
        except (FetchError, OSError) as exc:
            code = exc.code if isinstance(exc, FetchError) else "network-io-unavailable"
            report.add(_STAGE, "incomplete", code, prefix)
            if code == "registry-selection-limit" or deadline.clock.now() >= deadline.end:
                break
        else:
            _commit(row, partitions[prefix], choices, selected)
    result = Discovery(
        tuple(sorted(selected, key=lambda x: (net_key(x.prefix), x.cell.first, x.url)))
    )
    if result.managed & {item.url for item in selected if item.delegated}:
        report.add(_STAGE, "failure", "managed-and-delegated-reference-collision")
    report.finish(_STAGE)
    report.record_discovery(len(result.urls), len(result.managed))
    return result
