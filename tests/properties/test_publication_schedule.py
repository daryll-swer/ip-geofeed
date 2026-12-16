"""Replay independent publication timing fixtures through the real orchestrator."""

import unittest
from collections.abc import Callable, MutableMapping
from dataclasses import dataclass, replace
from itertools import product
from typing import cast
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import Discovery
from ip_geofeed.domain.networks import Network, network
from ip_geofeed.domain.reports import Report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.geofeed.parser import Feed, Location
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication.schedule import (
    Action,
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
from ip_geofeed.publication.verification import verify_publication
from tests.reference.scheduling import Step, trace_error
from tests.support.fixtures import Timer, complete_work
from tests.support.publication import EXPECTED, URL, discover_url

type Trace = tuple[str, float, float]
_NEW = "https://refreshed.example/feed"
_STALE = b"8.8.8.0/24,US,,Older,0002\r\n"


def _instrument_sleep(timer: Timer, trace: list[Trace], *, stall: bool, enabled: bool) -> Deadline:
    if not enabled:
        return timer.deadline
    slept = False

    def sleep(duration: float) -> None:
        nonlocal slept
        if stall and slept:
            raise AssertionError("scheduler retried sleep without clock progress")
        slept = True
        trace.append(("sleep", timer.tick, duration))
        if not stall:
            timer.sleep(duration)

    return Deadline(Clock(timer.clock.now, sleep, timer.clock.wall), timer.deadline.end)


def _interrupt_scheduled_actions(
    timer: Timer, preempt: Callable[[Action, float], float] | None
) -> Callable[[Schedule, PollState, Result, float], PollState]:
    advance = Schedule.advance

    def step(schedule: Schedule, state: PollState, result: Result, now: float) -> PollState:
        next_state = advance(schedule, state, result, now)
        if preempt is not None:
            timer.tick = preempt(next_state.action, timer.tick)
        return next_state

    return step


def _pause_after_dispatch_check(
    timer: Timer, pause: Callable[[Action, float], float] | None
) -> Callable[[Schedule, PollState, float], PollState]:
    before_action = Schedule.before_action

    def step(schedule: Schedule, state: PollState, now: float) -> PollState:
        checked = before_action(schedule, state, now)
        if pause is not None:
            timer.tick = pause(checked.action, timer.tick)
        return checked

    return step


def trace_run(
    end: float,
    *,
    delay: float = 0,
    max_age: int = 0,
    final: bool | None = True,
    interruption: Callable[[str, float], bool] = lambda _role, _now: False,
    stall: bool = False,
    preempt: Callable[[Action, float], float] | None = None,
    dispatch_pause: Callable[[Action, float], float] | None = None,
) -> tuple[tuple[Trace, ...], str]:
    """Drive callbacks only; no schedule or producer evidence decides expectations."""
    timer = Timer(end)
    trace: list[Trace] = []
    generation = 0
    report = Report("publication", "a" * 40)
    complete_work(report, "input")
    deadline = _instrument_sleep(
        timer, trace, stall=stall, enabled=any((stall, preempt, dispatch_pause))
    )

    def mark(role: str, budget: Deadline) -> None:
        trace.append((role, timer.tick, budget.end))
        if interruption(role, timer.tick):
            raise FetchError("synthetic-unavailable")

    def discover(budget: Deadline, status: Report) -> Discovery:
        nonlocal generation
        mark("discover", budget)
        generation += 1
        if generation == 1:
            timer.sleep(delay)
        return discover_url(URL if generation == 1 else _NEW, status)

    def current(budget: Deadline) -> bool:
        mark("regular", budget)
        return True

    def confirm(budget: Deadline) -> bool:
        mark("final", budget)
        if final is None:
            raise FetchError("synthetic-unavailable")
        return final

    def get(url: str, budget: Deadline, *, fresh: bool) -> Response:
        if not fresh:
            raise AssertionError("poll must request a fresh response")
        mark("initial body" if url == URL else "refreshed body", budget)
        body = _STALE if url == URL else EXPECTED
        return Response(200, body, {"cache-control": f"max-age={max_age}"}, url)

    transport = Mock()
    transport.get.side_effect = get
    with (
        patch.object(Schedule, "advance", _interrupt_scheduled_actions(timer, preempt)),
        patch.object(Schedule, "before_action", _pause_after_dispatch_check(timer, dispatch_pause)),
    ):
        verify_publication(
            EXPECTED, discover, current, transport, deadline, report, final_currency=confirm
        )
    return tuple(trace), finalise_report(report.snapshot()).outcome


@dataclass(frozen=True)
class _Scenario:
    window: int = 120
    discovery_ready: float = 0
    initial_match: bool = False
    refresh_guard_lag: float = 0
    interruption: tuple[str, int, Revision] | None = None
    late_dispatch: float = 0


def _script_confirm(
    state: PollState, action: Confirm, now: float, scenario: _Scenario
) -> tuple[Step, Revision, float]:
    generation = state.selection.generation if state.selection else 0
    sweep = 0
    finish_at = now
    match action.then:
        case Discover(generation):
            role = "discover guard"
        case Fetch() as fetch:
            role, generation, sweep = "read guard", fetch.sweep.generation, fetch.sweep.number
            if generation == 2:
                finish_at += scenario.refresh_guard_lag
        case Finish():
            role = "final"
        case _:
            role = "idle guard"
    revision = Revision.CURRENT
    if scenario.interruption is not None and scenario.interruption[:2] == (role, generation):
        revision = scenario.interruption[2]
    verdict = {
        Revision.CURRENT: "current",
        Revision.UNAVAILABLE: "unavailable",
        Revision.SUPERSEDED: "obsolete",
    }[revision]
    return Step(role, now, generation, sweep, verdict), revision, finish_at


def _script_operation(
    state: PollState, now: float, scenario: _Scenario
) -> tuple[Step, Result, float]:
    match state.action:
        case Confirm() as action:
            return _script_confirm(state, action, now, scenario)
        case Discover() as action:
            ready = max(now, scenario.discovery_ready) if action.generation == 1 else now
            result = Discovered(action, DiscoveryStatus.READY, (URL,))
            return Step("discover", now, action.generation), result, ready
        case Fetch() as action:
            generation = action.sweep.generation
            matches = generation == 2 or scenario.initial_match
            step = Step(
                "read", now, generation, action.sweep.number, "match" if matches else "mismatch"
            )
            return step, Fetched(action, matches, 0), now
        case Wait(until):
            return Step("wait", now), Waited(now), until
        case _:
            raise AssertionError("terminal action is not executable")


def _script_terminal(state: PollState, now: float) -> Step | None:
    match state.action:
        case Finish(FinishKind.ASSESS):
            generation = state.selection.generation if state.selection else 0
            sweep = state.sweep.identity.number if state.sweep else 0
            return Step("finish", now, generation, sweep)
        case StopIncomplete():
            return Step("incomplete", now)
        case Superseded():
            return Step("superseded", now)
        case _:
            return None


def _script_trace(scenario: _Scenario) -> tuple[Step, ...]:
    policy = Schedule.create(0, scenario.window, revision_seconds=45, backoff_cap=900)
    state = policy.begin()
    events: list[Step] = []
    now: float = 0
    for _ in range(24):
        if (
            isinstance(state.action, Confirm)
            and isinstance(state.action.then, Fetch)
            and state.action.then.sweep == SweepId(2, 1)
        ):
            now = max(now, scenario.late_dispatch)
        state = policy.before_action(state, now)
        if terminal := _script_terminal(state, now):
            # Terminal states cannot accept further I/O results.
            try:
                policy.advance(state, Revision.CURRENT, now)
            except ValueError:
                return (*events, terminal)
            raise AssertionError("terminal scheduler accepted another result")
        step, result, now = _script_operation(state, now, scenario)
        events.append(step)
        state = policy.advance(state, result, now)
    raise AssertionError("one-URL script did not terminate")


class SchedulingOracleTests(unittest.TestCase):
    def test_oracle_rejects_a_duplicate_pending_guard_after_an_intervening_wait(self) -> None:
        control = _script_trace(_Scenario(discovery_ready=2, initial_match=True))
        self.assertEqual(trace_error(control, 120), "")
        guard = next(i for i, step in enumerate(control) if step.kind == "read guard")
        duplicate = (
            *control[: guard + 1],
            Step("wait", 3),
            replace(control[guard], time=4),
            *(replace(step, time=4) for step in control[guard + 1 :]),
        )
        self.assertEqual(trace_error(duplicate, 120), "duplicate pending read guard")

    def test_generated_legal_traces_and_interruptions_agree_with_independent_oracle(self) -> None:
        scenarios: list[_Scenario] = []
        for ready, match, lag, interruption in product(
            (0, 89, 90, 99, 100),
            (False, True),
            (0, 19, 20),
            (None, ("discover guard", 2, Revision.UNAVAILABLE), ("final", 2, Revision.SUPERSEDED)),
        ):
            scenarios.append(_Scenario(120, ready, match, lag, interruption))
        for ready, lag in product((6449, 6510, 6599, 6600, 7109, 7110), (0, 44, 45)):
            # This table keeps the simulated lookup within the outer deadline.
            scenarios.append(_Scenario(7200, ready, False, lag))
        terminals: set[str] = set()
        for scenario in scenarios:
            with self.subTest(scenario=scenario):
                trace = _script_trace(scenario)
                self.assertEqual(trace_error(trace, scenario.window), "", trace)
                terminals.add(trace[-1].kind)
        self.assertEqual(terminals, {"finish", "incomplete", "superseded"})

    def test_oracle_detects_removed_late_guard_check_with_valid_control(self) -> None:
        scenario = _Scenario(late_dispatch=100)
        self.assertEqual(trace_error(_script_trace(scenario), 120), "")
        before_action = Schedule.before_action

        def bypass_guard_cutoff(policy: Schedule, state: PollState, now: float) -> PollState:
            if isinstance(state.action, Confirm) and isinstance(state.action.then, Fetch):
                return state
            return before_action(policy, state, now)

        with patch.object(Schedule, "before_action", bypass_guard_cutoff):
            trace = _script_trace(scenario)
        self.assertEqual(trace_error(trace, 120), "late read guard")

    def test_oracle_rejects_missing_final_stale_sweep_and_work_after_terminal(self) -> None:
        trace = _script_trace(_Scenario())
        self.assertEqual(trace_error(trace, 120), "")
        self.assertEqual(trace[-2].kind, "final")
        no_refresh_read = tuple(
            replace(step, sweep=0) if step.generation == 2 else step
            for step in trace
            if not (step.generation == 2 and step.kind in {"read guard", "read"})
        )
        self.assertEqual(trace_error(no_refresh_read, 120), "finished without a read")
        guarded = (
            *no_refresh_read[:-2],
            Step("read guard", 92, 2, 1, "current"),
            Step("wait", 93),
            *(replace(step, time=100) for step in no_refresh_read[-2:]),
        )
        self.assertEqual(trace_error(guarded, 120), "finished without a read")
        # A guard can exhaust the body window. Finish still requests
        # assessment after final confirmation; it is not a successful read.
        exhausted = _script_trace(_Scenario(late_dispatch=92, refresh_guard_lag=18))
        self.assertEqual(
            exhausted[-3:],
            (
                Step("read guard", 92, 2, 1, "current"),
                Step("final", 110, 2, 0, "current"),
                Step("finish", 110, 2, 0),
            ),
        )
        self.assertEqual(trace_error(exhausted, 120), "")
        premature = (*exhausted[:-2], Step("incomplete", 110))
        self.assertEqual(trace_error(premature, 120), "unexplained stop")
        early = (*guarded[:-3], Step("incomplete", 93))
        self.assertEqual(trace_error(early, 120), "finished without a read")
        unavailable = (*early[:-2], replace(early[-2], result="unavailable"), early[-1])
        self.assertEqual(trace_error(unavailable, 120), "")
        false_stop = (trace[0], Step("wait", 1, result="obsolete"), Step("superseded", 1))
        self.assertEqual(trace_error(false_stop, 120), "invalid result for action")
        matched = _script_trace(_Scenario(initial_match=True))
        self.assertEqual(
            trace_error((*matched[:-2], Step("incomplete", 4)), 120), "unexplained stop"
        )
        for mutated, reason in (
            ((*trace[:-2], trace[-1]), "missing final confirmation"),
            ((*trace[:-1], replace(trace[-1], generation=1)), "finished with stale sweep"),
            ((*trace, trace[-2]), "work after terminal"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(trace_error(mutated, 120), reason)
        retries = _script_trace(_Scenario(window=7200, discovery_ready=6449))
        self.assertEqual(trace_error(retries, 7200), "")
        fresh = next(
            i for i, item in enumerate(retries) if item.generation == 2 and item.kind == "discover"
        )
        idle = (
            *retries[: fresh + 1],
            Step("idle guard", 6601, 2, 0, "unavailable"),
            Step("incomplete", 6601),
        )
        self.assertEqual(trace_error(idle, 7200), "idle guard before polling")
        duplicate = tuple(
            replace(step, sweep=1)
            if (step.kind, step.generation, step.sweep) == ("read guard", 1, 2)
            else step
            for step in retries
        )
        self.assertEqual(trace_error(duplicate, 7200), "read guard reuses or skips a sweep")
        guard = next(i for i, step in enumerate(trace) if step.kind == "read guard")
        pending = (*trace[:guard], trace[guard], *trace[guard:])
        self.assertEqual(trace_error(pending, 120), "duplicate pending read guard")


class PublicationScheduleTests(unittest.TestCase):
    def test_sleep_without_clock_progress_stops_incomplete(self) -> None:
        for end, elapsed, first_wait in ((120, 0, 90), (7200, 0, 60), (7200, 6510, 90)):
            with self.subTest(end=end, elapsed=elapsed):
                trace, outcome = trace_run(end, delay=elapsed, stall=True)
                self.assertEqual(outcome, "incomplete")
                self.assertEqual(trace[-1], ("sleep", elapsed, first_wait))
                self.assertEqual(sum(role == "discover" for role, _, _ in trace), 1)

    def test_preemption_shortens_or_elides_the_actual_sleep(self) -> None:
        for resume, first_tick in ((20, 60), (61, 61)):
            with self.subTest(resume=resume):

                def preempt(action: Action, now: float, resume: float = resume) -> float:
                    return resume if now == 0 and isinstance(action, Wait) else now

                trace, outcome = trace_run(7200, preempt=preempt)
                self.assertEqual(outcome, "pass")
                self.assertEqual(
                    trace[4:6] if resume == 20 else trace[4:5],
                    (("sleep", 20, 40), ("regular", 60, 7200))
                    if resume == 20
                    else (("regular", 61, 7200),),
                )
                self.assertIn(("initial body", first_tick, 6600), trace)

    def test_sleep_rechecks_clock_after_dispatch_check_and_never_retries_a_stall(self) -> None:
        for resume, stall in ((20, False), (60, False), (61, False), (20, True)):
            with self.subTest(resume=resume, stall=stall):

                def preempt(action: Action, now: float, resume: float = resume) -> float:
                    return resume if now == 0 and isinstance(action, Wait) else now

                trace, outcome = trace_run(7200, dispatch_pause=preempt, stall=stall)
                first_sleep = (("sleep", 20, 40),) if resume == 20 else ()
                if stall:
                    self.assertEqual(outcome, "incomplete")
                    self.assertEqual(trace[4:], first_sleep)
                else:
                    retry = max(60, resume)
                    self.assertEqual(outcome, "pass")
                    self.assertEqual(
                        trace[4 : 6 + len(first_sleep)],
                        (*first_sleep, ("regular", retry, 7200), ("initial body", retry, 6600)),
                    )

    def test_preemption_cannot_launch_a_late_optional_guard(self) -> None:
        for initial, cache_age in ((6449, 0), (0, 600)):
            with self.subTest(initial=initial):

                def preempt(action: Action, now: float) -> float:
                    if isinstance(action, Confirm):
                        if isinstance(action.then, Fetch):
                            if action.then.sweep == SweepId(1, 2):
                                return 6511
                        elif now == 120:
                            # The intermediate idle currency check was only timely at t=120.
                            return 6511
                    return now

                trace, outcome = trace_run(7200, delay=initial, max_age=cache_age, preempt=preempt)
                self.assertEqual(outcome, "pass")
                self.assertNotIn(("regular", 6511, 7200), trace)
                self.assertIn(("discover", 6600, 7200), trace)
                self.assertEqual(sum(role == "initial body" for role, _, _ in trace), 1)

    def test_preemption_rechecks_the_pending_rediscovery_guard(self) -> None:
        for dispatch, refreshed in ((7109.999, True), (7110, False), (7111, False)):
            with self.subTest(dispatch=dispatch):

                def preempt(action: Action, now: float, dispatch: float = dispatch) -> float:
                    return dispatch if action == Confirm(Discover(2)) else now

                trace, outcome = trace_run(7200, delay=6510, preempt=preempt)
                self.assertEqual(outcome, "pass" if refreshed else "incomplete")
                self.assertEqual(("discover", dispatch, 7200) in trace, refreshed)
                self.assertEqual(("regular", dispatch, 7200) in trace, refreshed)

    def test_short_window_keeps_refresh_and_separate_final_confirmation(self) -> None:
        trace: tuple[Trace, ...] = (
            ("regular", 0, 120),
            ("discover", 0, 120),
            ("regular", 0, 120),
            ("initial body", 0, 90),
            ("regular", 90, 120),
            ("discover", 90, 120),
            ("regular", 90, 120),
            ("refreshed body", 90, 110),
            ("final", 90, 120),
        )
        self.assertEqual(trace_run(120), (trace, "pass"))
        self.assertEqual(trace_run(120, final=False), (trace, "superseded"))
        self.assertEqual(trace_run(120, final=None), (trace, "incomplete"))
        self.assertEqual(
            trace_run(120, interruption=lambda role, now: role == "regular" and now == 90),
            (trace[:5], "incomplete"),
        )

    def test_slow_discovery_does_not_spend_the_refresh_reserve_on_an_optional_guard(self) -> None:
        trace: tuple[Trace, ...] = (
            ("regular", 0, 7200),
            ("discover", 0, 7200),
            ("regular", 6450, 7200),
            ("initial body", 6450, 6600),
            ("regular", 6600, 7200),
            ("discover", 6600, 7200),
            ("regular", 6600, 7200),
            ("refreshed body", 6600, 7155),
            ("final", 6600, 7200),
        )
        self.assertEqual(trace_run(7200, delay=6450, max_age=600), (trace, "pass"))

    def test_pure_initial_transition_stops_when_currency_is_unavailable(self) -> None:
        schedule = Schedule.create(0, 120, revision_seconds=45, backoff_cap=900)
        initial = schedule.begin()
        self.assertIsInstance(initial.action, Confirm)
        stopped = schedule.advance(initial, Revision.UNAVAILABLE, 32)
        self.assertIsInstance(stopped.action, StopIncomplete)
        self.assertIsInstance(initial.action, Confirm)

    def test_generation_and_sweep_transitions_require_matching_results(self) -> None:
        # A refresh invalidates work even when the trusted selection does not change.
        policy = Schedule.create(0, 120, revision_seconds=45, backoff_cap=900)
        state = policy.advance(policy.begin(), Revision.CURRENT, 0)
        first = Discover(1)
        second = Discover(2)
        urls = (URL,)
        with self.assertRaisesRegex(ValueError, "pending action"):
            policy.advance(state, Discovered(second, DiscoveryStatus.READY, urls), 0)
        state = policy.advance(state, Discovered(first, DiscoveryStatus.READY, urls), 0)
        state = policy.advance(state, Revision.CURRENT, 0)
        early = Fetch(SweepId(1, 1), 0, URL, 90, 100)
        self.assertEqual(state.action, early)
        waiting = policy.advance(state, Fetched(early, False, 0), 0)
        refreshing = policy.advance(waiting, Waited(0), 90)
        self.assertEqual(refreshing.action, Confirm(second))
        discovering = policy.advance(refreshing, Revision.CURRENT, 90)
        self.assertIsNone(discovering.selection)
        self.assertIsNone(discovering.sweep)
        state = policy.advance(discovering, Discovered(second, DiscoveryStatus.READY, urls), 93)
        late = Fetch(SweepId(2, 1), 0, URL, 110, 100)
        self.assertEqual(state.action, Confirm(late))
        state = policy.advance(state, Revision.CURRENT, 99)
        with self.assertRaisesRegex(ValueError, "pending action"):
            policy.advance(state, Fetched(early, True, 0), 100)
        unavailable = policy.advance(state, SweepUnavailable(late), 99)
        self.assertIsInstance(unavailable.action, StopIncomplete)
        self.assertIsNone(unavailable.sweep)
        final = policy.advance(state, Fetched(late, True, 0), 107)
        terminal = (
            (Revision.CURRENT, Finish(FinishKind.ASSESS)),
            (Revision.UNAVAILABLE, StopIncomplete()),
            (Revision.SUPERSEDED, Superseded()),
        )
        for revision, expected in terminal:
            with self.subTest(revision=revision):
                done = policy.advance(final, revision, 112)
                self.assertEqual(done.action, expected)
                with self.assertRaisesRegex(ValueError, "pending action"):
                    policy.advance(done, Revision.CURRENT, 113)

    def test_cutoff_during_a_later_url_guard_never_completes_the_sweep(self) -> None:
        # Both URLs are eligible at 6600. The second guard may cross the
        # guard-start cutoff, but a read can only start strictly before 7155.
        for guard_returns, should_fetch in (
            (7110, True),
            (7154, True),
            (7155, False),
            (7199, False),
        ):
            with self.subTest(tick=guard_returns):
                policy = Schedule.create(0, 7200, revision_seconds=45, backoff_cap=900)
                state = policy.advance(policy.begin(), Revision.CURRENT, 0)
                state = policy.advance(
                    state, Discovered(Discover(1), DiscoveryStatus.READY, (URL,)), 6600
                )
                state = policy.advance(state, Revision.CURRENT, 6600)
                urls = (URL, _NEW)
                state = policy.advance(
                    state, Discovered(Discover(2), DiscoveryStatus.READY, urls), 6600
                )
                state = policy.advance(state, Revision.CURRENT, 6600)
                first = Fetch(SweepId(2, 1), 0, URL, 7155, 7110)
                state = policy.advance(state, Fetched(first, True, 0), 7109)
                second = Fetch(SweepId(2, 1), 1, _NEW, 7155, 7110)
                self.assertEqual(state.action, Confirm(second))
                state = policy.advance(state, Revision.CURRENT, guard_returns)
                if should_fetch:
                    self.assertEqual(state.action, second)
                    state = policy.advance(state, Fetched(second, True, 0), guard_returns)
                self.assertEqual(state.action, Confirm(Finish(FinishKind.ASSESS)))
                sweep = state.sweep
                if sweep is None:
                    self.fail("at least the first read belongs to this sweep")
                self.assertEqual(sweep.fetched, 2 if should_fetch else 1)

    def test_feed_does_not_share_mutable_input_rows(self) -> None:
        key = network("8.8.8.0/24")
        rows = {key: ("US", "", "", "0001")}
        feed = Feed(rows, ())
        rows.clear()
        self.assertEqual(feed.rows, {key: ("US", "", "", "0001")})
        with self.assertRaises(TypeError):
            cast(MutableMapping[Network, Location], feed.rows)[key] = ("AU", "", "", "")
