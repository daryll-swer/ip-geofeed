"""Verify exact publication bytes while the accepted revision is current."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

from ip_geofeed.authority.discovery import Discovery
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.results import CURRENCY_CHECK_SECONDS, PUBLICATION_WINDOW, Check, Finding, Result

_REFRESH_RESERVE = 600
_CURRENCY_INTERVAL = 120
_BACKOFF_CAP = 15 * 60
_BYTE_MISMATCH = Finding("publication-byte-mismatch")


def _cache_delay(response: Response, wall: float) -> int:
    control = response.headers.get("cache-control", "").lower()
    if re.search(r"(?:^|,)\s*(?:no-cache|no-store)(?:[\s,=]|$)", control):
        return 0
    age_header = response.headers.get("age", "")
    age = int(age_header) if re.fullmatch(r"[0-9]{1,9}", age_header) else 0
    for key in ("s-maxage", "max-age"):
        match = re.search(r"(?:^|,)\s*" + key + r'\s*=\s*"?([0-9]{1,9})"?(?:\s*,|\s*$)', control)
        if match:
            return min(_BACKOFF_CAP, max(0, int(match[1]) - age))
    try:
        expires = parsedate_to_datetime(response.headers.get("expires", "")).timestamp()
        return max(0, min(_BACKOFF_CAP, int(expires - wall)))
    except OSError, OverflowError, TypeError, ValueError:
        return 0


@dataclass(frozen=True)
class _Phase:
    download_by: float
    first_guard_before: float
    repeat_guard_before: float
    last_wake: float

    @staticmethod
    def pair(start: float, end: float) -> tuple[_Phase, _Phase]:
        # Reserve rediscovery, then separate regular and final currency budgets.
        reserve = min(_REFRESH_RESERVE, (end - start) / 4)
        refresh_at = end - reserve
        guard_reserve = min(CURRENCY_CHECK_SECONDS, reserve / 3)
        download_by = end - guard_reserve
        first_guard_before = download_by - guard_reserve
        optional_budget = 2 * CURRENCY_CHECK_SECONDS
        early_cutoff = refresh_at - optional_budget
        late_cutoff = end - optional_budget
        lead = min(15, max(0.0, (late_cutoff - refresh_at) / 2))
        return (
            _Phase(refresh_at, first_guard_before, early_cutoff, early_cutoff),
            _Phase(download_by, first_guard_before, late_cutoff, late_cutoff - lead),
        )


@dataclass(frozen=True)
class _Read:
    evaluated: bool
    finding: Finding | None = None
    cache_delay: int = 0


@dataclass(frozen=True)
class _Sweep:
    reads: tuple[_Read, ...]

    def matches(self, count: int) -> bool:
        return len(self.reads) == count and all(
            read.evaluated and read.finding is None for read in self.reads
        )


class _Stop(Exception):
    """Stop polling, with no code only when the revision is proven obsolete."""

    def __init__(self, code: str | None) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class _Verification:
    raw: bytes
    discover: Callable[[Deadline], Discovery]
    current: Callable[[Deadline], bool]
    transport: Transport
    deadline: Deadline
    final_currency: Callable[[Deadline], bool]
    selection: Discovery | None = None
    backoff: int = 60
    early_mismatch: bool = False

    def _confirm(self, *, final: bool = False) -> None:
        check = self.final_currency if final else self.current
        try:
            self.deadline.remaining()
            # Currency callbacks bound their own calls. The download cutoff
            # limits dispatch, not the revision channel's deadline.
            current = check(self.deadline)
            if current:
                self.deadline.remaining()
        except FetchError, OSError:
            code = (
                "publication-final-check-unavailable"
                if final
                else "publication-currency-unavailable"
            )
            raise _Stop(code) from None
        if not current:
            raise _Stop(None)

    def _discover(self) -> tuple[str, ...]:
        # Once rediscovery starts, neither the old selection nor its findings
        # attest to the new generation, even if the URL set would be identical.
        self.selection = None
        try:
            self.deadline.remaining()
            self.selection = self.discover(self.deadline)
            self.deadline.remaining()
        except FetchError, OSError:
            raise _Stop("publication-discovery-unavailable") from None
        return tuple(sorted(self.selection.urls))

    def _read(self, url: str, budget: Deadline) -> _Read:
        try:
            response = self.transport.get(url, budget, fresh=True)
            budget.remaining()
        except FetchError, OSError:
            return _Read(False, Finding("publication-fetch-unavailable"))
        cache_delay = _cache_delay(response, budget.clock.wall())
        if response.status == 304:
            return _Read(False, Finding("publication-fetch-unavailable"), cache_delay)
        if response.status != 200:
            return _Read(True, Finding("publication-http-status"), cache_delay)
        if response.body != self.raw:
            # The full body is enough evidence; parsing it cannot affect byte equality.
            return _Read(True, _BYTE_MISMATCH, cache_delay)
        return _Read(True, cache_delay=cache_delay)

    def _sweep(
        self, urls: tuple[str, ...], phase: _Phase, *, repeat: bool, early: bool
    ) -> _Sweep | None:
        reads: list[_Read] = []
        clock = self.deadline.clock
        guard_before = phase.repeat_guard_before if repeat else phase.first_guard_before
        budget = Deadline(clock, phase.download_by)
        # Check currency on entry and periodically during long sweeps. The
        # revision channel's request budget must not depend on the URL count.
        check_at = clock.now()
        for url in urls:
            now = clock.now()
            if now >= min(guard_before, budget.end):
                break
            if now >= check_at:
                self._confirm()
                check_at = clock.now() + _CURRENCY_INTERVAL
            if clock.now() >= budget.end:
                break
            # Only a download attempt replaces an earlier sweep. A guard
            # that crosses the cutoff before the first attempt does not.
            read = self._read(url, budget)
            reads.append(read)
            if early and read.finding == _BYTE_MISMATCH:
                self.early_mismatch = True
        return _Sweep(tuple(reads)) if reads else None

    def _sleep_until(self, wake: float) -> None:
        clock = self.deadline.clock
        while (before := clock.now()) < wake:
            clock.sleep(wake - before)
            if clock.now() <= before:
                raise _Stop("publication-final-check-unavailable")

    def _wait_for_repeat(self, wake: float) -> None:
        clock = self.deadline.clock
        while (now := clock.now()) < wake:
            self._sleep_until(min(wake, now + _CURRENCY_INTERVAL))
            if clock.now() < wake:
                self._confirm()

    def _poll(self, urls: tuple[str, ...], phase: _Phase, *, early: bool) -> _Sweep | None:
        sweep = self._sweep(urls, phase, repeat=False, early=early)
        while (now := self.deadline.clock.now()) < phase.last_wake:
            if sweep is not None and sweep.matches(len(urls)):
                break
            cache = max((read.cache_delay for read in sweep.reads), default=0) if sweep else 0
            self._wait_for_repeat(min(now + max(self.backoff, cache), phase.last_wake))
            self.backoff = min(_BACKOFF_CAP, 2 * self.backoff)
            replacement = self._sweep(urls, phase, repeat=True, early=early)
            if replacement is not None:
                sweep = replacement
        return sweep

    def _ready(self) -> bool:
        return self.selection is not None and self.selection.check.complete

    def _result(
        self, feeds: Check, findings: tuple[Finding, ...] = (), *, superseded: bool = False
    ) -> Result:
        selection = self.selection
        authority = selection.check if selection is not None else Check("authority", None, 0)
        discovered = selection.findings if selection is not None else ()
        # Retain the observation only as a diagnostic, never as refreshed work.
        if self.early_mismatch and not superseded and not feeds.complete:
            findings += (Finding("publication-mismatch-observed"),)
        return Result((authority, feeds), discovered + findings, superseded=superseded)

    def _finish(self, urls: tuple[str, ...], sweep: _Sweep | None) -> Result:
        self._confirm(final=True)
        reads = sweep.reads if sweep else ()
        findings = tuple(read.finding for read in reads if read.finding is not None)
        if not urls:
            findings += (Finding("no-managed-publications"),)
        elif len(reads) < len(urls):
            findings += (Finding("publication-final-check-unavailable"),)
        return self._result(
            Check("feeds", len(urls), sum(read.evaluated for read in reads)), findings
        )

    def run(self, initial: _Phase, refreshed: _Phase) -> Result:
        try:
            self._confirm()
            urls = self._discover()
            if not self._ready():
                return self._result(Check("feeds", None, 0))
            if not urls:
                return self._finish(urls, None)

            sweep = self._poll(urls, initial, early=True)
            if sweep is not None and sweep.matches(len(urls)):
                return self._finish(urls, sweep)

            # No early mismatch is conclusive, even when rediscovery is interrupted.
            self._sleep_until(initial.download_by)
            if self.deadline.clock.now() >= refreshed.first_guard_before:
                raise _Stop("publication-final-check-unavailable")
            self._confirm()
            urls = self._discover()
            if not self._ready():
                return self._result(Check("feeds", None, 0))
            return self._finish(urls, self._poll(urls, refreshed, early=False) if urls else None)
        except _Stop as stop:
            # Without confirmed currency, even an empty selection must not
            # give the run all its expected evaluations.
            expected = len(self.selection.urls) if self.selection is not None else 0
            findings = (Finding(stop.code),) if stop.code is not None else ()
            return self._result(
                Check("feeds", (expected or None) if self._ready() else None, 0),
                findings,
                superseded=stop.code is None,
            )


def verify_publication(
    raw: bytes,
    discover: Callable[[Deadline], Discovery],
    current: Callable[[Deadline], bool],
    transport: Transport,
    deadline: Deadline,
    *,
    final_currency: Callable[[Deadline], bool] | None = None,
) -> Result:
    """Check selected URLs against accepted bytes in at most two hours.

    Discovery and currency callbacks run under the outer deadline. Only a
    fresh, completed response counts; lost currency invalidates the sweep.
    """
    start = deadline.clock.now()
    end = min(deadline.end, start + PUBLICATION_WINDOW)
    budget = deadline if end == deadline.end else Deadline(deadline.clock, end)
    final = current if final_currency is None else final_currency
    verification = _Verification(raw, discover, current, transport, budget, final)
    return verification.run(*_Phase.pair(start, end))
