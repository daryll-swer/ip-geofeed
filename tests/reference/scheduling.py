"""Independent trace rules for the one-URL scheduling fixtures.

Times are elapsed seconds in the two documented test windows. A guard
can return after its start cutoff; only a download needs a separate
in-budget start. The oracle checks legal traces, not backoff arithmetic.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    kind: str
    time: float
    generation: int = 0
    sweep: int = 0
    result: str = ""


@dataclass(frozen=True)
class _Bounds:
    refresh: int
    initial_guard: int
    final_body: int
    early_retry: int
    late_retry: int


_WINDOWS = {
    120: _Bounds(90, 100, 110, 0, 30),
    7200: _Bounds(6600, 7110, 7155, 6510, 7110),
}
_TERMINALS = {"finish", "incomplete", "superseded"}
_GUARDS = {"discover guard", "read guard", "idle guard", "final"}
_LOST = {"unavailable": "incomplete", "obsolete": "superseded"}


def _read_guard_error(
    step: Step, bounds: _Bounds, generation: int, sweep: int, seen: set[tuple[int, int]]
) -> str:
    identity = step.generation, step.sweep
    if not generation or identity != (generation, sweep + 1):
        return "read guard reuses or skips a sweep"
    if identity in seen:
        return "duplicate pending read guard"
    seen.add(identity)
    end = {
        (1, False): min(bounds.initial_guard, bounds.refresh),
        (1, True): bounds.early_retry,
        (2, False): bounds.initial_guard,
        (2, True): bounds.late_retry,
    }[generation, bool(sweep)]
    return "late read guard" if step.time >= end else ""


def _guard_error(
    step: Step,
    window: int,
    bounds: _Bounds,
    generation: int,
    sweep: int,
    seen: set[tuple[int, int]],
) -> str:
    if step.kind not in _GUARDS:
        return ""
    if step.time >= window:
        return "guard at expiry"
    if step.kind == "discover guard":
        if step.generation != generation + 1 or step.generation > 2:
            return "wrong discovery generation"
        if generation and not bounds.refresh <= step.time < bounds.initial_guard:
            return "rediscovery guard outside reserve"
    if step.kind == "read guard":
        return _read_guard_error(step, bounds, generation, sweep, seen)
    if step.kind == "idle guard" and (not sweep or step.generation != generation):
        return "idle guard before polling"
    if step.kind == "idle guard" and step.time >= (
        bounds.early_retry if generation == 1 else bounds.late_retry
    ):
        return "late idle guard"
    return ""


def _work_error(
    step: Step, last: Step, bounds: _Bounds, generation: int, sweep: int, seen: set[tuple[int, int]]
) -> str:
    if step.kind == "discover" and (last.kind, last.result, last.generation) != (
        "discover guard",
        "current",
        step.generation,
    ):
        return "missing discovery guard"
    if (
        step.kind in {"final", "incomplete"}
        and generation == 2
        and not sweep
        and last.result not in _LOST
    ):
        # The script always supplies the requested body. A real executor
        # can separately report an unavailable sweep, outside this fixture.
        # A late dispatch or a slow guard can exhaust the download window.
        # The executor then assesses the missing body as incomplete.
        cutoff = bounds.final_body if (generation, 1) in seen else bounds.initial_guard
        if step.time < cutoff:
            return "finished without a read"
    if step.kind == "read":
        if (last.kind, last.result, last.generation, last.sweep) != (
            "read guard",
            "current",
            step.generation,
            step.sweep,
        ):
            return "missing read guard"
        if (step.generation, step.sweep) != (generation, sweep + 1):
            return "read reuses or skips a sweep"
        if step.time >= (bounds.refresh if generation == 1 else bounds.final_body):
            return "late read"
    return ""


def _closure_error(step: Step, last: Step, generation: int, sweep: int, matched: bool) -> str:
    if expected := _LOST.get(last.result):
        return "" if step.kind == expected else "work after loss of currency"
    if step.kind == "superseded":
        return "supersession without confirmation"
    if last.kind == "final" and step.kind != "finish":
        return "work after final confirmation"
    if step.kind == "finish":
        if (last.kind, last.result) != ("final", "current"):
            return "missing final confirmation"
        if (step.generation, step.sweep) != (generation, sweep):
            return "finished with stale sweep"
        if generation != 2 and not matched:
            return "finished mismatch without rediscovery"
    return ""


def _action_error(step: Step) -> str:
    if step.kind in _GUARDS:
        results = {"current", *_LOST}
    elif step.kind == "read":
        results = {"match", "mismatch"}
    elif step.kind in _TERMINALS | {"discover", "wait"}:
        results = {""}
    else:
        return "unknown action"
    return "invalid result for action" if step.result not in results else ""


def trace_error(trace: tuple[Step, ...], window: int) -> str:
    """Reject illegal order, timing or closure in one-URL observation traces."""
    bounds = _WINDOWS[window]
    generation = sweep = 0
    matched = False
    seen: set[tuple[int, int]] = set()
    last = Step("begin", 0)
    if not trace or trace[0].kind != "discover guard":
        return "missing initial guard"
    for step in trace:
        if last.kind in _TERMINALS:
            return "work after terminal"
        if not last.time <= step.time <= window:
            return "clock outside window"
        error = (
            _action_error(step)
            or _closure_error(step, last, generation, sweep, matched)
            or _guard_error(step, window, bounds, generation, sweep, seen)
            or _work_error(step, last, bounds, generation, sweep, seen)
        )
        if error:
            return error
        # This script has no failed discovery, unavailable sweep or stalled
        # wait. Only a lost guard or exhausted initial window can stop it.
        if (
            step.kind == "incomplete"
            and last.result not in _LOST
            and (matched or generation != 1 or step.time < bounds.initial_guard)
        ):
            return "unexplained stop"
        if step.kind == "discover":
            generation, sweep, matched = step.generation, 0, False
        elif step.kind == "read":
            sweep, matched = step.sweep, step.result == "match"
        last = step
    return "" if last.kind in _TERMINALS else "missing terminal"
