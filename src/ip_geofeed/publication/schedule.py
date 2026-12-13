"""Pure publication scheduling; the executor supplies all times and results."""

from dataclasses import dataclass, field, replace
from enum import Enum, auto

_REFRESH_RESERVE = 600
_LAST_SWEEP_LEAD = 15
_CURRENCY_INTERVAL = 120


class Revision(Enum):
    """Result of a regular or final revision confirmation."""

    CURRENT = auto()
    UNAVAILABLE = auto()
    SUPERSEDED = auto()


class DiscoveryStatus(Enum):
    """A blocked or incomplete discovery is not a proven empty selection."""

    READY = auto()
    BLOCKED = auto()
    INCOMPLETE = auto()


@dataclass(frozen=True)
class Discover:
    """Replace discovery and its dependent publication work."""

    generation: int


@dataclass(frozen=True)
class Discovered:
    """Discovery result tied to the generation that requested it."""

    request: Discover
    status: DiscoveryStatus
    urls: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class SweepId:
    """Name a sweep within one discovery generation."""

    generation: int
    number: int


@dataclass(frozen=True)
class Fetch:
    """Read one URL under a sweep's download and guard-start cutoffs."""

    sweep: SweepId
    index: int
    url: str = field(repr=False)
    download_by: float
    guard_before: float


@dataclass(frozen=True)
class Fetched:
    """Scheduling summary of a completed fetch action, possibly unsuccessful."""

    request: Fetch
    matched: bool
    cache_delay: int


@dataclass(frozen=True)
class SweepUnavailable:
    """The executor could not acknowledge the start of a replacement sweep."""

    request: Fetch


@dataclass(frozen=True)
class _Wake:
    check_until: float
    skip_optional_at: float
    mandatory_at: float


@dataclass(frozen=True)
class Wait:
    """Wait until an absolute tick."""

    until: float
    wake: _Wake


@dataclass(frozen=True)
class Waited:
    """Last clock sample before sleeping or skipping an elapsed wait."""

    checked_at: float


class FinishKind(Enum):
    """Determine which terminal evidence the executor can record."""

    BLOCKED = auto()
    NO_MANAGED = auto()
    ASSESS = auto()


@dataclass(frozen=True)
class Finish:
    """Record the terminal result after any required revision confirmation."""

    kind: FinishKind


@dataclass(frozen=True)
class StopIncomplete:
    """Stop without assessing bodies; emit a diagnostic if not already known."""

    final_check_unavailable: bool = False


@dataclass(frozen=True)
class Superseded:
    """A revision lookup established that this run is obsolete."""


@dataclass(frozen=True)
class Confirm:
    """Check revision currency before the next action."""

    then: Discover | Fetch | _Wake | Finish | StopIncomplete


type Action = Confirm | Discover | Fetch | Wait | Finish | StopIncomplete | Superseded
type Result = Revision | Discovered | Fetched | SweepUnavailable | Waited


@dataclass(frozen=True)
class _Selection:
    generation: int
    urls: tuple[str, ...] = field(repr=False)


@dataclass(frozen=True)
class Sweep:
    """Summary of one sweep; body evidence remains with the executor."""

    identity: SweepId
    fetched: int
    matched: bool
    cache_delay: int


@dataclass(frozen=True)
class PollState:
    """Immutable pending action and latest generation and sweep."""

    action: Action
    selection: _Selection | None = None
    sweep: Sweep | None = None
    backoff: int = 60


@dataclass(frozen=True)
class Schedule:
    """Absolute cutoffs are separate from the executor's revision budget."""

    end: float
    refresh_at: float
    download_by: float
    initial_guard_before: float
    early_optional_before: float
    late_optional_before: float
    last_wake: float
    backoff_cap: int

    @classmethod
    def create(
        cls, start: float, end: float, *, revision_seconds: int, backoff_cap: int
    ) -> Schedule:
        reserve = min(_REFRESH_RESERVE, max(0.0, end - start) / 4)
        refresh_at = end - reserve
        # The first refreshed sweep can use a proportional reserve on short
        # windows. An optional repeat must allow two full revision calls.
        guard_reserve = min(revision_seconds, reserve / 3)
        download_by = end - guard_reserve
        optional_budget = 2 * revision_seconds
        late_optional_before = end - optional_budget
        lead = min(_LAST_SWEEP_LEAD, max(0.0, (late_optional_before - refresh_at) / 2))
        return cls(
            end,
            refresh_at,
            download_by,
            download_by - guard_reserve,
            refresh_at - optional_budget,
            late_optional_before,
            late_optional_before - lead,
            backoff_cap,
        )

    def begin(self) -> PollState:
        return PollState(Confirm(Discover(1)))

    def before_action(self, state: PollState, now: float) -> PollState:
        """Recheck time-sensitive actions just before dispatch, without doing work."""
        match state.action:
            case Wait() as wait if now >= wait.until:
                return self._after_wake(state, wait, now)
            case Confirm(Discover(generation=2)) if now >= self.initial_guard_before:
                return replace(state, action=StopIncomplete(final_check_unavailable=True))
            case Confirm(Fetch() as fetch) if now >= min(fetch.download_by, fetch.guard_before):
                return self._after_sweep(state, now)
            case Confirm(_Wake() as wake) if now >= wake.check_until:
                return self._wait_or_poll(state, wake, now)
            case Fetch() as fetch if now >= fetch.download_by:
                return self._after_sweep(state, now)
            case _:
                return state

    def advance(self, state: PollState, result: Result, now: float) -> PollState:
        """Accept just the result of the current action, never a terminal result."""
        match state.action, result:
            case Confirm(then), Revision.CURRENT:
                return self._confirmed(state, then, now)
            case Confirm(), Revision.UNAVAILABLE:
                return replace(state, action=StopIncomplete())
            case Confirm(), Revision.SUPERSEDED:
                return replace(state, action=Superseded())
            case Discover() as request, Discovered() if request == result.request:
                return self._discovered(state, result, now)
            case Fetch() as request, Fetched() if request == result.request:
                return self._fetched(state, result, now)
            case Fetch() as request, SweepUnavailable() if (
                request == result.request and request.index == 0
            ):
                return replace(state, action=StopIncomplete(), sweep=None)
            case Wait() as wait, Waited(checked_at):
                if checked_at < wait.until and now <= checked_at:
                    return replace(state, action=StopIncomplete(final_check_unavailable=True))
                return self._after_wake(state, wait, now)
            case _:
                raise ValueError("publication result does not match the pending action")

    def _confirmed(
        self, state: PollState, then: Discover | Fetch | _Wake | Finish | StopIncomplete, now: float
    ) -> PollState:
        if isinstance(then, Discover):
            return replace(state, action=then, selection=None, sweep=None)
        if isinstance(then, Fetch) and now >= then.download_by:
            return self._after_sweep(state, now)
        if isinstance(then, _Wake):
            return self._wait_or_poll(state, then, now)
        return replace(state, action=then)

    def _discovered(self, state: PollState, result: Discovered, now: float) -> PollState:
        if result.status == DiscoveryStatus.INCOMPLETE:
            return replace(state, action=StopIncomplete())
        if now >= self.end:
            return replace(state, action=Confirm(StopIncomplete()))
        if result.status == DiscoveryStatus.BLOCKED:
            return replace(state, action=Finish(FinishKind.BLOCKED))
        if not result.urls:
            return replace(state, action=Confirm(Finish(FinishKind.NO_MANAGED)))
        if result.urls != tuple(sorted(set(result.urls))):
            raise ValueError("publication selection must be sorted and distinct")
        selection = _Selection(result.request.generation, result.urls)
        return self._poll(replace(state, selection=selection), now, optional=False)

    def _poll(self, state: PollState, now: float, *, optional: bool) -> PollState:
        selection = self._selection(state)
        if selection.generation == 1:
            if now >= self.initial_guard_before:
                return replace(state, action=StopIncomplete(final_check_unavailable=True))
            if now >= self.refresh_at:
                return replace(state, action=Confirm(Discover(2)))
        if optional and selection.generation == 2 and now >= self.late_optional_before:
            return self._final(state)
        by, before = self._sweep_limits(selection.generation, optional=optional)
        number = 1 if state.sweep is None else state.sweep.identity.number + 1
        return self._next_url(state, SweepId(selection.generation, number), 0, by, before, now)

    def _sweep_limits(self, generation: int, *, optional: bool) -> tuple[float, float]:
        if generation == 1:
            before = self.early_optional_before if optional else self.initial_guard_before
            return self.refresh_at, before
        before = self.late_optional_before if optional else self.initial_guard_before
        return self.download_by, before

    def _next_url(
        self, state: PollState, sweep: SweepId, index: int, by: float, before: float, now: float
    ) -> PollState:
        urls = self._selection(state).urls
        if index == len(urls) or now >= min(by, before):
            return self._after_sweep(state, now)
        return replace(state, action=Confirm(Fetch(sweep, index, urls[index], by, before)))

    def _fetched(self, state: PollState, result: Fetched, now: float) -> PollState:
        fetch = result.request
        previous = state.sweep if fetch.index else None
        summary = Sweep(
            fetch.sweep,
            fetch.index + 1,
            result.matched and (previous is None or previous.matched),
            max(result.cache_delay, previous.cache_delay if previous else 0),
        )
        return self._next_url(
            replace(state, sweep=summary),
            fetch.sweep,
            summary.fetched,
            fetch.download_by,
            fetch.guard_before,
            now,
        )

    def _after_sweep(self, state: PollState, now: float) -> PollState:
        selection = self._selection(state)
        early = selection.generation == 1
        if early and now >= self.refresh_at:
            return self._poll(state, now, optional=True)
        sweep = state.sweep
        if sweep is not None and sweep.matched and sweep.fetched == len(selection.urls):
            return self._final(state)
        if not early and now >= self.last_wake:
            return self._final(state)
        latest = self.refresh_at if early else self.last_wake
        cutoff = min(latest, self.early_optional_before if early else self.late_optional_before)
        delay = max(state.backoff, sweep.cache_delay if sweep else 0)
        wake = _Wake(min(now + delay, cutoff), cutoff, latest)
        return self._wait_or_poll(
            replace(state, backoff=min(self.backoff_cap, 2 * state.backoff)), wake, now
        )

    def _after_wake(self, state: PollState, wait: Wait, now: float) -> PollState:
        if now < wait.wake.check_until:
            return replace(state, action=Confirm(wait.wake))
        return self._wait_or_poll(state, wait.wake, now)

    def _wait_or_poll(self, state: PollState, wake: _Wake, now: float) -> PollState:
        if now < wake.check_until:
            until = min(wake.check_until, now + _CURRENCY_INTERVAL)
            return replace(state, action=Wait(until, wake))
        if wake.skip_optional_at <= now < wake.mandatory_at:
            # A periodic currency check here could consume the rediscovery reserve.
            return replace(state, action=Wait(wake.mandatory_at, wake))
        return self._poll(state, now, optional=True)

    @staticmethod
    def _selection(state: PollState) -> _Selection:
        if state.selection is None:
            raise ValueError("publication sweep needs a discovery selection")
        return state.selection

    @staticmethod
    def _final(state: PollState) -> PollState:
        return replace(state, action=Confirm(Finish(FinishKind.ASSESS)))
