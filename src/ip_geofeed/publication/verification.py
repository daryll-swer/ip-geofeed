"""Poll managed references for exact bytes while the accepted revision is current."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from ip_geofeed.authority.discovery import Discovery
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.reports import (
    CURRENCY_CHECK_SECONDS,
    Report,
    ReportOutcome,
    StageReason,
    StageState,
)
from ip_geofeed.geofeed.parser import parse_feed
from ip_geofeed.github.ref_channel import MainRefChecks
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport
from ip_geofeed.publication.cache import BACKOFF_CAP, cache_delay
from ip_geofeed.publication.schedule import (
    Confirm,
    Discover,
    Discovered,
    DiscoveryStatus,
    Fetch,
    Fetched,
    Finish,
    FinishKind,
    PollState,
    Result,
    Revision,
    Schedule,
    StopIncomplete,
    Superseded,
    SweepId,
    SweepUnavailable,
    Wait,
    Waited,
)

_STAGE: Final = "publication"

type _Discover = Callable[[Deadline, Report], Discovery]
type _Current = Callable[[Deadline], bool]


@dataclass(frozen=True)
class _PollResult:
    outcome: ReportOutcome
    code: str = ""
    cache_delay: int = 0
    byte_mismatch: bool = False


@dataclass
class _Execution:
    expected: bytes
    discovery: _Discover
    current: _Current
    transport: Transport
    deadline: Deadline
    report: Report
    final_currency: _Current | None = None
    results: dict[str, _PollResult] = field(default_factory=dict)
    checkpoints: MainRefChecks | None = None
    sweep: SweepId | None = None

    def confirm(self, action: Confirm) -> Revision:
        check = self._revision_check(action)
        # Every guard replaces the prior currency proof, including a failed final check.
        self.report.reset("currency")
        self.report.start("currency", ("head",))
        try:
            self.deadline.remaining()
            self.report.attempt("currency", "head")
            try:
                current = check(self.deadline)
            except OSError:
                raise FetchError("network-io-unavailable") from None
            if current:
                self.deadline.remaining()
        except FetchError as exc:
            self.report.add("currency", "incomplete", exc.code)
            return Revision.UNAVAILABLE
        self.report.evaluate("currency", "head")
        if not current:
            self.report.supersede()
            if self.report.execution("authority").work.expected is None:
                self.report.skip("authority", StageReason.STALE_REVISION)
            return Revision.SUPERSEDED
        self.report.finish("currency")
        return Revision.CURRENT

    def _revision_check(self, action: Confirm) -> _Current:
        if isinstance(action.then, Finish):
            return self.final_currency or self.current
        if self.checkpoints is not None:
            if isinstance(action.then, Discover):
                return self.checkpoints.discover
            if isinstance(action.then, Fetch):
                return self.checkpoints.poll if action.then.index else self.checkpoints.before_sweep
        return self.current

    def discover(self, request: Discover) -> Discovered:
        self.report.reset("authority")
        self.results.clear()
        self.sweep = None
        try:
            self.deadline.remaining()
            selected = self.discovery(self.deadline, self.report)
        except FetchError as exc:
            self.report.add("authority", "incomplete", exc.code)
            selected = Discovery(())
        if not self.report.matches_selection(choice.witness() for choice in selected.selected):
            self.report.add("publication", "incomplete", "authority-selection-mismatch")
            return Discovered(request, DiscoveryStatus.INCOMPLETE)
        if self.report.execution(
            "authority"
        ).state != StageState.COMPLETE or self.report.has_failure("authority"):
            return Discovered(request, DiscoveryStatus.BLOCKED)
        return Discovered(request, DiscoveryStatus.READY, tuple(sorted(selected.managed)))

    def _read(self, url: str, budget: Deadline) -> _PollResult:
        try:
            response = self.transport.get(url, budget, fresh=True)
            budget.remaining()
        except OSError:
            return _PollResult("incomplete", "network-io-unavailable")
        except FetchError as exc:
            return _PollResult("incomplete", exc.code)
        byte_mismatch = False
        try:
            if response.status != 200:
                delay = cache_delay(response, self.deadline.clock.wall())
                return _PollResult("failure", "publication-http-status", delay)
            delay = cache_delay(response, self.deadline.clock.wall())
            if response.body == self.expected:
                return _PollResult("pass", cache_delay=delay)
            byte_mismatch = True
            try:
                parse_feed(response.body, own=True, check_budget=budget.remaining)
            except InputError as exc:
                verdict = _PollResult(
                    exc.severity,
                    "managed-" + exc.code,
                    delay,
                    byte_mismatch=exc.severity == "incomplete",
                )
            else:
                verdict = _PollResult("failure", "publication-byte-mismatch", delay)
            budget.remaining()
        except FetchError as exc:
            return _PollResult("incomplete", exc.code, byte_mismatch=byte_mismatch)
        return verdict

    def fetch(self, action: Fetch, urls: tuple[str, ...]) -> Fetched | SweepUnavailable:
        budget = Deadline(self.deadline.clock, action.download_by)
        if action.index == 0:
            # The guard alone did not replace the previous sweep. Starting this
            # one destroys it even if the start acknowledgement or first read fails.
            self.report.reset(_STAGE)
            self.report.start(_STAGE, urls)
            self.results.clear()
            self.sweep = action.sweep
            if not self._start_sweep(budget):
                return SweepUnavailable(action)
        if action.sweep != self.sweep:
            raise ValueError("publication fetch does not belong to the active sweep")
        self.report.attempt(_STAGE, action.url)
        result = self._read(action.url, budget)
        self.results[action.url] = result
        return Fetched(action, result.outcome == "pass", result.cache_delay)

    def _start_sweep(self, budget: Deadline) -> bool:
        if self.checkpoints is None:
            return True
        try:
            if self.checkpoints.start_sweep(budget):
                return True
        except FetchError as exc:
            self.report.add(_STAGE, "incomplete", exc.code)
        else:
            self.report.add(_STAGE, "incomplete", "main-reference-ipc-unavailable")
        return False

    def finish(self, action: Finish, state: PollState) -> None:
        if action.kind == FinishKind.BLOCKED:
            self.report.skip(_STAGE, StageReason.AUTHORITY_BLOCKED)
        elif action.kind == FinishKind.NO_MANAGED:
            self.report.skip(_STAGE, StageReason.NO_MANAGED_URLS)
            self.report.add(_STAGE, "warning", "no-managed-publications")
        else:
            identity = state.sweep.identity if state.sweep else None
            if identity != self.sweep or state.selection is None:
                raise ValueError("publication finish does not belong to the active sweep")
            self._assess(state.selection.urls)

    def _assess(self, urls: tuple[str, ...]) -> None:
        # Record exact-byte evidence first so it survives if other findings fill the report.
        for url in urls:
            if (verdict := self.results.get(url)) is not None and verdict.byte_mismatch:
                self.report.add(_STAGE, "failure", "publication-byte-mismatch", work_id=url)
        for url in urls:
            self._record(url)
        self.report.finish(_STAGE)

    def _record(self, url: str) -> None:
        verdict = self.results.get(url)
        if verdict is None:
            self.report.add(_STAGE, "incomplete", "publication-final-check-unavailable")
            return
        if verdict.outcome != "incomplete" or verdict.byte_mismatch:
            self.report.evaluate(
                _STAGE,
                url,
                Disposition.COMPLETE if verdict.outcome == "pass" else Disposition.FAILURE,
            )
        if verdict.outcome != "pass":
            # A diagnostic parse does not invalidate a full body that proved divergence.
            severity = "warning" if verdict.byte_mismatch else verdict.outcome
            self.report.add(_STAGE, severity, verdict.code, work_id=url)

    def run(self, schedule: Schedule) -> None:
        state = schedule.begin()
        while True:
            state = schedule.before_action(state, self.deadline.clock.now())
            action = state.action
            if isinstance(action, Finish):
                self.finish(action, state)
                return
            if isinstance(action, StopIncomplete):
                if action.final_check_unavailable:
                    self.report.add(_STAGE, "incomplete", "publication-final-check-unavailable")
                return
            if isinstance(action, Superseded):
                return
            result = self._execute(action, state)
            state = schedule.advance(state, result, self.deadline.clock.now())
            if isinstance(result, Discovered) and state.selection is not None:
                self.report.start(_STAGE, state.selection.urls)

    def _execute(self, action: Confirm | Discover | Fetch | Wait, state: PollState) -> Result:
        if isinstance(action, Confirm):
            return self.confirm(action)
        if isinstance(action, Discover):
            return self.discover(action)
        if isinstance(action, Wait):
            clock = self.deadline.clock
            checked_at = clock.now()
            if (remaining := action.until - checked_at) > 0:
                clock.sleep(remaining)
            return Waited(checked_at)
        if state.selection is None:
            raise ValueError("publication fetch lacks a selection")
        return self.fetch(action, state.selection.urls)


def verify_publication(
    expected: bytes,
    discovery: _Discover,
    current: _Current,
    transport: Transport,
    deadline: Deadline,
    report: Report,
    *,
    final_currency: _Current | None = None,
    checkpoints: MainRefChecks | None = None,
) -> None:
    """Poll managed publications and refresh discovery before final mismatch findings."""
    execution = _Execution(
        expected,
        discovery,
        current,
        transport,
        deadline,
        report,
        final_currency,
        checkpoints=checkpoints,
    )
    execution.run(
        Schedule.create(
            deadline.clock.now(),
            deadline.end,
            revision_seconds=CURRENCY_CHECK_SECONDS,
            backoff_cap=BACKOFF_CAP,
        )
    )
