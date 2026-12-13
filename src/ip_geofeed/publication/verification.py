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

_DISCOVERY_REFRESH_RESERVE = 10 * 60
_LAST_SWEEP_LEAD = 15
_CURRENCY_INTERVAL = 120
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
class _Poll:
    expected: bytes
    discovery: _Discover
    current: _Current
    transport: Transport
    deadline: Deadline
    report: Report
    final_currency: _Current | None = None
    results: dict[str, _PollResult] = field(default_factory=dict)
    checkpoints: MainRefChecks | None = None

    def guard(self, *, final: bool = False, check: _Current | None = None) -> bool:
        # Every guard replaces the prior currency proof, including a failed final check.
        self.report.reset("currency")
        self.report.start("currency", ("head",))
        try:
            self.deadline.remaining()
            self.report.attempt("currency", "head")
            check = (self.final_currency or self.current) if final else check or self.current
            try:
                current = check(self.deadline)
            except OSError:
                raise FetchError("network-io-unavailable") from None
            if current:
                self.deadline.remaining()
        except FetchError as exc:
            self.report.add("currency", "incomplete", exc.code)
            return False
        self.report.evaluate("currency", "head")
        if not current:
            self.report.supersede()
            if self.report.execution("authority").work.expected is None:
                self.report.skip("authority", StageReason.STALE_REVISION)
            return False
        self.report.finish("currency")
        return True

    def discover(self) -> set[str] | None:
        self.report.reset("authority")
        self.results.clear()
        try:
            self.deadline.remaining()
            selected = self.discovery(self.deadline, self.report)
        except FetchError as exc:
            self.report.add("authority", "incomplete", exc.code)
            selected = Discovery(())
        if not self.report.matches_selection(choice.witness() for choice in selected.selected):
            self.report.add("publication", "incomplete", "authority-selection-mismatch")
            return None
        return selected.managed

    def fetch(self, url: str, budget: Deadline) -> _PollResult:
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

    def poll(self, urls: set[str], budget: Deadline, latest_guard: float) -> bool:
        # A guard may use the remaining download time before any new fetch starts.
        # Once a fetch starts, only this sweep can prove a result.
        sweep: dict[str, _PollResult] = {}
        for url in sorted(urls):
            if budget.clock.now() >= min(budget.end, latest_guard):
                break
            check = None
            if self.checkpoints is not None:
                check = self.checkpoints.poll if sweep else self.checkpoints.before_sweep
            if not self.guard(check=check):
                return False
            if budget.clock.now() >= budget.end:
                break
            if not sweep:
                self.report.reset(_STAGE)
                self.report.start(_STAGE, urls)
                self.results = sweep
                if not self._start_sweep(budget):
                    return False
            self.report.attempt(_STAGE, url)
            self.results = sweep
            sweep[url] = self.fetch(url, budget)
        return True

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

    def matched(self, urls: set[str]) -> bool:
        if not all(url in self.results and self.results[url].outcome == "pass" for url in urls):
            return False
        if self.guard(final=True):
            for url in urls:
                self.report.evaluate(_STAGE, url)
            self.report.finish(_STAGE)
        return True

    def wait(
        self, now: float, backoff: int, latest_wake: float, *, guard_before: float | None = None
    ) -> bool:
        delay = max([backoff] + [item.cache_delay for item in self.results.values()])
        cutoff = latest_wake if guard_before is None else min(latest_wake, guard_before)
        wake = min(now + delay, cutoff)
        clock = self.deadline.clock
        while (remaining := wake - clock.now()) > 0:
            clock.sleep(min(_CURRENCY_INTERVAL, remaining))
            # The next poll already checks currency at the final wake.
            if clock.now() < wake and not self.guard():
                return False
        # Once optional work closes, wait for mandatory rediscovery without
        # starting another ordinary guard that could consume its reserve.
        if cutoff < latest_wake and (tick := clock.now()) >= cutoff:
            while tick < latest_wake:
                clock.sleep(latest_wake - tick)
                tick = clock.now()
        return True

    def finish(self, urls: set[str], *, refreshed: bool) -> None:
        if not refreshed:
            self.report.add(_STAGE, "incomplete", "publication-final-check-unavailable")
            return
        if not self.guard(final=True):
            return
        # Record exact-byte evidence first so it survives if other findings fill the report.
        if any(self.results[url].byte_mismatch for url in urls if url in self.results):
            self.report.add(_STAGE, "failure", "publication-byte-mismatch")
        for url in sorted(urls):
            verdict = self.results.get(url)
            if verdict is None:
                self.report.add(_STAGE, "incomplete", "publication-final-check-unavailable")
                continue
            if verdict.outcome != "incomplete" or verdict.byte_mismatch:
                self.report.evaluate(
                    _STAGE,
                    url,
                    Disposition.COMPLETE if verdict.outcome == "pass" else Disposition.FAILURE,
                )
            if verdict.outcome != "pass":
                # Once complete bytes prove divergence, the optional parse cannot
                # invalidate that evidence. Missing bodies still remain incomplete.
                severity = "warning" if verdict.byte_mismatch else verdict.outcome
                self.report.add(_STAGE, severity, verdict.code)
        self.report.finish(_STAGE)

    def plan(self, urls: set[str]) -> bool:
        # Check expiry after discovery, even if it returned no URLs.
        if self.deadline.clock.now() >= self.deadline.end:
            self.guard()
            return False
        if self.report.execution(
            "authority"
        ).state != StageState.COMPLETE or self.report.has_failure("authority"):
            self.report.skip(_STAGE, StageReason.AUTHORITY_BLOCKED)
            return False
        if not urls:
            if self.guard(final=True):
                self.report.skip(_STAGE, StageReason.NO_MANAGED_URLS)
                self.report.add(_STAGE, "warning", "no-managed-publications")
            return False
        self.report.start(_STAGE, urls)
        return True

    def select(self) -> set[str] | None:
        # A regular currency check still uses the true deadline and IPC budget.
        if not self.guard(check=self.checkpoints.discover if self.checkpoints else None):
            return None
        urls = self.discover()
        if urls is None:
            return None
        return urls if self.plan(urls) else None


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
    poll = _Poll(
        expected,
        discovery,
        current,
        transport,
        deadline,
        report,
        final_currency,
        checkpoints=checkpoints,
    )
    refresh_reserve = min(_DISCOVERY_REFRESH_RESERVE, (deadline.end - deadline.clock.now()) / 4)
    refresh_time = deadline.end - refresh_reserve
    # Leave room for one ordinary guard, the last downloads, and final confirmation.
    # On short windows split the final phase; never shorten an actual IPC call.
    guard_reserve = min(CURRENCY_CHECK_SECONDS, refresh_reserve / 3)
    downloads = Deadline(deadline.clock, deadline.end - guard_reserve)
    latest_guard = downloads.end - guard_reserve
    # An optional replacement must leave the full ordinary and final IPC budgets.
    # A short window can still attempt its first post-refresh sweep.
    optional_guard = deadline.end - 2 * CURRENCY_CHECK_SECONDS
    last_sweep = optional_guard - min(
        _LAST_SWEEP_LEAD, max(0.0, (optional_guard - refresh_time) / 2)
    )
    refresh_at: float | None = refresh_time
    urls = poll.select()
    if urls is None:
        return
    backoff = 60
    sweep_guard = latest_guard
    while (now := deadline.clock.now()) < (
        latest_guard if refresh_at is not None else optional_guard
    ):
        if refresh_at is not None and now >= refresh_at:
            urls = poll.select()
            if urls is None:
                return
            refresh_at = None
            sweep_guard = latest_guard
        budget = downloads if refresh_at is None else Deadline(deadline.clock, refresh_at)
        if not poll.poll(urls, budget, sweep_guard):
            return
        now = deadline.clock.now()
        if refresh_at is not None and now >= refresh_at:
            continue
        if poll.matched(urls):
            return
        if refresh_at is None and now >= last_sweep:
            break
        sweep_guard = (
            optional_guard if refresh_at is None else refresh_at - 2 * CURRENCY_CHECK_SECONDS
        )
        wake = last_sweep if refresh_at is None else refresh_at
        if not poll.wait(now, backoff, wake, guard_before=sweep_guard):
            return
        backoff = min(BACKOFF_CAP, backoff * 2)
    poll.finish(urls, refreshed=refresh_at is None)
