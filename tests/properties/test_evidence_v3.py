"""Independent v3 wire and recovery oracles; do not use the report producer."""

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal
from unittest.mock import Mock, patch

from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.domain.reports import RunBinding
from ip_geofeed.github.issues import TrackingIssue, update
from ip_geofeed.github.reporting import validate_report
from ip_geofeed.networking.deadlines import FetchError
from tools import live_checks

type Mode = Literal["audit", "publication"]
type Outcome = Literal["pass", "warning", "incomplete"]
type Object = dict[str, object]

REVISION = "c" * 40
BINDING = RunBinding(123, 2)
RUN_STAMP: Object = {"id": 123, "attempt": 2}
EVALUATED = datetime(2001, 1, 1, 0, 5, tzinfo=UTC)
TICK = timedelta(microseconds=1)
ATTEMPT = EvaluationWindow(EVALUATED - TICK, EVALUATED + TICK)
EVALUATION_DAY = EvaluationWindow(
    datetime(2001, 1, 1, tzinfo=UTC), datetime(2001, 1, 2, tzinfo=UTC)
)
OBSERVED: Object = {
    "scope": "ripe-ris-bgp-state",
    "snapshot_at": "2001-01-01T00:00:00Z",
    "evaluated_at": "2001-01-01T00:05:00Z",
    "snapshot_rows": 20,
    "collectors": 4,
    "matching_paths": 12,
    "prefixes": 7,
}
LEGACY_OBSERVED: Object = {
    "scope": "ripe-ris-bgp-state",
    "timestamp": "2001-01-01T00:00:00+00:00",
    "collectors": 4,
    "matching_paths": 12,
    "prefixes": 7,
}
COUNTS = ("snapshot_rows", "collectors", "matching_paths", "prefixes")


def _execution(
    state: str, reason: str | None, expected: int | None, attempted: int, evaluated: int
) -> Object:
    return {
        "state": state,
        "reason": reason,
        "work": {"expected": expected, "attempted": attempted, "evaluated": evaluated},
    }


def _complete(count: int) -> Object:
    return _execution("complete", None, count, count, count)


def _document(
    mode: Mode, *, observations: object, prefixes: int = 7, unavailable: bool = False
) -> Object:
    stages: Object = {"input": _complete(1), "authority": _complete(9)}
    findings: list[Object] = []
    outcome: Outcome = "pass"
    if mode == "publication":
        stages.update(currency=_complete(1), publication=_complete(2))
    else:
        stages.update(bgp=_complete(1), feeds=_complete(3), rpki=_complete(prefixes))
        if unavailable:
            outcome = "incomplete"
            stages["bgp"] = _execution("incomplete", "work-incomplete", 1, 1, 0)
            stages["rpki"] = _execution("skipped", "bgp-unavailable", None, 0, 0)
            findings.append({"stage": "bgp", "severity": "incomplete", "code": "http-timeout"})
        elif prefixes == 0:
            outcome = "warning"
            stages["rpki"] = _execution("skipped", "no-observed-routes", 0, 0, 0)
            findings.append(
                {"stage": "bgp", "severity": "warning", "code": "no-observed-origin-routes"}
            )
    return {
        "version": 3,
        "mode": mode,
        "revision": REVISION,
        "outcome": outcome,
        "stages": stages,
        "observations": observations,
        "discovery": {"selected_urls": 3, "managed_urls": 2},
        "findings": findings,
    }


def _encode(document: Object) -> str:
    return json.dumps(document, separators=(",", ":"))


def _forwarded(document: Object, stamp: object = RUN_STAMP) -> str:
    # Do not use the adapter to construct evidence for the receiver oracle.
    return _encode(document | {"run": stamp})


def _child_output(raw: str) -> bytes:
    return (raw + "\n").encode("ascii")


def _incomplete_payload(*modes: Mode) -> dict[str, str]:
    return {
        "title": "Geofeed validation findings",
        "state": "open",
        "body": "<!-- ip-geofeed-live-audit:v1 -->\n\n"
        "Current geofeed checks require attention.\n\n"
        + "".join(f"- `{mode}`: **incomplete** (missing or invalid report)\n" for mode in modes),
    }


def _count_document(rows: int, collectors: int, paths: int, prefixes: int) -> Object:
    # Only vary the observation under test; co-vary RPKI scope to keep it valid.
    changed: Object = dict(zip(COUNTS, (rows, collectors, paths, prefixes), strict=True))
    return _document("audit", observations=OBSERVED | changed, prefixes=prefixes)


class EvidenceV3Tests(unittest.TestCase):
    def accepted(
        self,
        mode: Mode,
        document: Object,
        outcome: Outcome = "pass",
        *,
        window: EvaluationWindow | None = ATTEMPT,
    ) -> None:
        raw = _encode(document)
        code = 2 if outcome == "incomplete" else 0
        self.assertEqual(validate_report(raw, mode, REVISION), outcome)
        frame = _child_output(raw)
        self.assertEqual(live_checks._report(frame, mode, REVISION, code, audit_window=window), raw)
        with self.assertRaises(ValueError):
            live_checks._report(frame, mode, REVISION, 0 if code else 2, audit_window=window)

    def rejected(
        self, mode: Mode, raw: str, status: int = 0, *, window: EvaluationWindow = ATTEMPT
    ) -> None:
        with self.assertRaisesRegex(ValueError, "invalid report"):
            validate_report(raw, mode, REVISION)
        with self.assertRaises(ValueError):
            live_checks._report(_child_output(raw), mode, REVISION, status, audit_window=window)

    def test_only_integer_v3_accepted_in_both_modes(self) -> None:
        for mode in ("audit", "publication"):
            good = _document(mode, observations=OBSERVED if mode == "audit" else {})
            with self.subTest(mode=mode, version=3):
                self.accepted(mode, good, window=ATTEMPT if mode == "audit" else None)
            for version in (2, 3.0, "3", True, None, 4):
                with self.subTest(mode=mode, version=version):
                    self.rejected(mode, _encode(good | {"version": version}))
            with self.subTest(mode=mode, version="legacy report"):
                legacy = good | {"version": 2}
                if mode == "audit":
                    legacy["observations"] = LEGACY_OBSERVED
                self.rejected(mode, _encode(legacy))

    def test_correlated_count_boundaries_and_distinct_rpki_scope(self) -> None:
        controls: tuple[tuple[tuple[int, int, int, int], Outcome], ...] = (
            ((0, 0, 0, 0), "warning"),
            ((1, 1, 0, 0), "warning"),
            ((1, 1, 1, 1), "pass"),
            ((3, 3, 1, 1), "pass"),  # Non-origin rows still identify collectors.
            ((30_000, 1_000, 30_000, 30_000), "pass"),
            ((30_000, 1_000, 30_000, 1), "pass"),  # Repeated paths, one distinct prefix.
        )
        for counts, outcome in controls:
            with self.subTest(valid=counts):
                self.accepted("audit", _count_document(*counts), outcome)
        for counts in (
            (30_001, 1_000, 30_000, 30_000),
            (30_000, 1_001, 30_000, 30_000),
            (30_000, 1_000, 30_001, 30_000),
            (1, 2, 1, 1),
            (0, 1, 0, 0),
            (1, 0, 0, 0),
            (2, 1, 1, 2),
            (1, 1, 1, 0),
            (1, 1, 0, 1),
        ):
            with self.subTest(invalid=counts):
                self.rejected("audit", _encode(_count_document(*counts)))
        wrong_work = OBSERVED | {"prefixes": 1, "matching_paths": 2}
        self.accepted("audit", _document("audit", observations=wrong_work, prefixes=1))
        self.rejected("audit", _encode(_document("audit", observations=wrong_work, prefixes=2)))

    def test_count_types_are_strict_even_when_numerically_equal(self) -> None:
        for count, confused, outcome in ((0, False, "warning"), (1, True, "pass")):
            valid = OBSERVED | dict.fromkeys(COUNTS, count)
            doc = _document("audit", observations=valid, prefixes=count)
            self.assertEqual(validate_report(_encode(doc), "audit", REVISION), outcome)
            for field, value in product(COUNTS, (confused, float(count), str(count), None, -1)):
                with self.subTest(count=count, field=field, value=value):
                    self.rejected("audit", _encode(doc | {"observations": valid | {field: value}}))

    def test_age_uses_reported_evaluation_with_exact_inclusive_boundaries(self) -> None:
        for snapshot, evaluated, valid in (
            ("00:05:00Z", "00:00:00Z", True),
            ("00:05:00.000001Z", "00:00:00Z", False),
            ("00:05:00Z", "00:00:00.000001Z", True),
            ("00:00:00Z", "00:00:00Z", True),
            ("00:00:00Z", "11:59:59.999999Z", True),
            ("00:00:00Z", "12:00:00Z", True),
            ("00:00:00.000001Z", "12:00:00.000001Z", True),
            ("00:00:00Z", "12:00:00.000001Z", False),
        ):
            with self.subTest(snapshot=snapshot, evaluated=evaluated):
                # Historic instants: do not time freshness against reconciliation or wall time.
                obs = OBSERVED | {
                    "snapshot_at": f"2001-01-01T{snapshot}",
                    "evaluated_at": f"2001-01-01T{evaluated}",
                }
                doc = _document("audit", observations=obs)
                if valid:
                    self.accepted("audit", doc, window=EVALUATION_DAY)
                else:
                    self.rejected("audit", _encode(doc), window=EVALUATION_DAY)

    def test_timestamps_require_canonical_utc_z_on_both_fields(self) -> None:
        invalid = (
            "2001-01-01T00:02:00+00:00",
            "2001-01-01T01:02:00+01:00",
            "2001-01-01T00:02:00z",
            "2001-01-01T00:02:00",
            "2001-01-01 00:02:00Z",
            "20010101T000200Z",
            "2001-01-01T00:02Z",
            "2001-01-01T00:02:00,000001Z",
            "2001-01-01T00:02:00Z ",
            "2001-02-29T00:02:00Z",
            "2001-01-01T00:02:60Z",
            978_307_320,
            None,
        )
        for field, value in product(("snapshot_at", "evaluated_at"), invalid):
            with self.subTest(field=field, value=value):
                doc = _document("audit", observations=OBSERVED | {field: value})
                self.rejected("audit", _encode(doc), window=EVALUATION_DAY)

    def test_observation_shape_absence_and_duplicate_keys(self) -> None:
        empty = _document("audit", observations={}, unavailable=True)
        self.accepted("audit", empty, "incomplete", window=None)
        self.rejected("audit", _encode(empty | {"observations": OBSERVED}), 2)
        self.rejected("publication", _encode(_document("publication", observations=OBSERVED)))
        invalid: list[object] = [{}, None, [], OBSERVED | {"timestamp": "2001-01-01T00:00:00Z"}]
        invalid.append(OBSERVED | {"scope": "unknown"})
        invalid.extend({k: v for k, v in OBSERVED.items() if k != key} for key in OBSERVED)
        for index, observation in enumerate(invalid):
            with self.subTest(invalid_shape=index):
                self.rejected("audit", _encode(_document("audit", observations=observation)))
        raw = _encode(_document("audit", observations=OBSERVED))
        for before, after in (
            ('"version":3', '"version":3,"version":3'),
            ('"snapshot_rows":20', '"snapshot_rows":20,"snapshot_rows":20'),
            ('"snapshot_rows":20', '"snapshot_rows":0,"snapshot_rows":20'),
        ):
            with self.subTest(duplicate=after):
                self.assertEqual(raw.count(before), 1)
                self.rejected("audit", raw.replace(before, after, 1))

    def test_only_two_current_valid_passes_write_a_close_payload(self) -> None:
        audit = _document("audit", observations=OBSERVED)
        publication = _document("publication", observations={})
        legacy_audit = audit | {
            "version": 2,
            "observations": LEGACY_OBSERVED | {"collectors": 1_001},
        }
        legacy_publication = publication | {"version": 2}
        cases: tuple[tuple[Object, Object, tuple[Mode, ...]], ...] = (
            (audit, publication, ()),
            (legacy_audit, publication, ("audit",)),
            (audit, legacy_publication, ("publication",)),
            (legacy_audit, legacy_publication, ("audit", "publication")),
            (audit | {"observations": OBSERVED | {"snapshot_rows": 11}}, publication, ("audit",)),
            (audit | {"observations": OBSERVED | {"collectors": 0}}, publication, ("audit",)),
            (
                audit
                | {"observations": OBSERVED | {"evaluated_at": "2001-01-01T12:00:00.000001Z"}},
                publication,
                ("audit",),
            ),
            (audit, publication | {"observations": OBSERVED}, ("publication",)),
        )
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        for index, (left, right, invalid_modes) in enumerate(cases):
            with self.subTest(case=index):
                issues = Mock()
                issues.find.return_value = earlier
                action = update(
                    issues,
                    lambda: ATTEMPT,
                    _forwarded(left),
                    _forwarded(right),
                    REVISION,
                    run=BINDING,
                )
                if not invalid_modes:
                    self.assertEqual(action, "closed")
                    issues.write.assert_called_once_with(
                        earlier, {"state": "closed", "state_reason": "completed"}
                    )
                else:
                    self.assertEqual(action, "updated")
                    issues.write.assert_called_once_with(
                        earlier, _incomplete_payload(*invalid_modes)
                    )
        issues = Mock()
        self.assertEqual(
            update(
                issues,
                lambda: None,
                _forwarded(audit),
                _forwarded(publication),
                REVISION,
                run=BINDING,
            ),
            "superseded",
        )
        issues.find.assert_not_called()
        issues.write.assert_not_called()

    def test_closure_uses_the_exact_current_attempt_at_both_reads(self) -> None:
        audit = _forwarded(_document("audit", observations=OBSERVED))
        publication = _forwarded(_document("publication", observations={}))
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        before_attempt = EvaluationWindow(EVALUATED + TICK, EVALUATED + 2 * TICK)
        after_attempt = EvaluationWindow(ATTEMPT.start, EVALUATED - TICK)
        for window, expected in (
            (EvaluationWindow(ATTEMPT.start, EVALUATED), "closed"),
            (EvaluationWindow(EVALUATED, ATTEMPT.end), "closed"),
            (before_attempt, "updated"),
            (after_attempt, "updated"),
        ):
            with self.subTest(window=window):
                issues = Mock()
                issues.find.return_value = earlier
                current = Mock(side_effect=(window, window))
                self.assertEqual(
                    update(issues, current, audit, publication, REVISION, run=BINDING), expected
                )
                self.assertEqual(current.call_count, 2)
                payload = (
                    {"state": "closed", "state_reason": "completed"}
                    if expected == "closed"
                    else _incomplete_payload("audit")
                )
                issues.write.assert_called_once_with(earlier, payload)

        for first, second in (
            (ATTEMPT, before_attempt),
            (ATTEMPT, EvaluationWindow(EVALUATED, ATTEMPT.end)),  # New attempt still encloses it.
            (ATTEMPT, after_attempt),  # Same attempt start, no longer encloses it.
            (after_attempt, ATTEMPT),  # A stale audit becoming eligible also needs a new decision.
        ):
            with self.subTest(first=first, second=second):
                issues = Mock()
                issues.find.return_value = earlier
                current = Mock(side_effect=(first, second))
                with self.assertRaisesRegex(FetchError, "workflow-report-window-changed"):
                    update(issues, current, audit, publication, REVISION, run=BINDING)
                issues.find.assert_called_once_with()
                issues.write.assert_not_called()

        for latest, expected in (
            (None, "superseded"),
            (EvaluationWindow(ATTEMPT.start, ATTEMPT.end + TICK), "closed"),
        ):
            with self.subTest(rechecked=latest):
                issues = Mock()
                issues.find.return_value = earlier
                current = Mock(side_effect=(ATTEMPT, latest))
                self.assertEqual(
                    update(issues, current, audit, publication, REVISION, run=BINDING), expected
                )
                self.assertEqual(current.call_count, 2)
                if expected == "closed":
                    issues.write.assert_called_once_with(
                        earlier, {"state": "closed", "state_reason": "completed"}
                    )
                else:
                    issues.write.assert_not_called()

    def test_same_revision_reports_must_belong_to_the_current_run_and_attempt(self) -> None:
        modes: tuple[Mode, ...] = ("audit", "publication")
        documents = {
            mode: _document(mode, observations=OBSERVED if mode == "audit" else {})
            for mode in modes
        }
        current = {mode: _forwarded(document) for mode, document in documents.items()}
        earlier = TrackingIssue(42, "Tracking", "Earlier", "open", None)
        wrong_stamps: dict[str, object] = {
            "same run, previous attempt": {"id": 123, "attempt": 1},
            "same run, future attempt": {"id": 123, "attempt": 3},
            "another run, same attempt": {"id": 124, "attempt": 2},
            "missing id": {"attempt": 2},
            "missing attempt": {"id": 123},
            "null stamp": None,
            "float id": {"id": 123.0, "attempt": 2},
            "float attempt": {"id": 123, "attempt": 2.0},
            "extra field": RUN_STAMP | {"revision": REVISION},
        }
        for mode in modes:
            document = documents[mode]
            mutants = {case: _forwarded(document, stamp) for case, stamp in wrong_stamps.items()}
            mutants["missing stamp"] = _encode(document)
            for case, mutant in mutants.items():
                with self.subTest(mode=mode, case=case):
                    reports = current | {mode: mutant}
                    issues = Mock()
                    issues.find.return_value = earlier
                    action = update(
                        issues,
                        lambda: ATTEMPT,
                        reports["audit"],
                        reports["publication"],
                        REVISION,
                        run=BINDING,
                    )
                    self.assertEqual(action, "updated")
                    issues.write.assert_called_once_with(earlier, _incomplete_payload(mode))

        # Simulate a selective rerun reusing both outputs, then a full rerun
        # exporting two fresh stamps. The SHA and evaluation window never change.
        previous = {
            mode: _forwarded(doc, {"id": 123, "attempt": 1}) for mode, doc in documents.items()
        }
        for case, reports, binding, expected in (
            ("first run attempt", previous, RunBinding(123, 1), "closed"),
            ("reuse both previous outputs", previous, BINDING, "updated"),
            ("fresh outputs on rerun", current, BINDING, "closed"),
        ):
            with self.subTest(case=case):
                issues = Mock()
                issues.find.return_value = earlier
                action = update(
                    issues,
                    lambda: ATTEMPT,
                    reports["audit"],
                    reports["publication"],
                    REVISION,
                    run=binding,
                )
                self.assertEqual(action, expected)
                payload = (
                    {"state": "closed", "state_reason": "completed"}
                    if expected == "closed"
                    else _incomplete_payload(*modes)
                )
                issues.write.assert_called_once_with(earlier, payload)

    def test_adapter_stamps_both_modes_and_rejects_child_supplied_bindings(self) -> None:
        for mode in ("audit", "publication"):
            document = _document(mode, observations=OBSERVED if mode == "audit" else {})
            child = _encode(document)
            for binding, stamp in (
                (RunBinding(123, 1), {"id": 123, "attempt": 1}),
                (BINDING, RUN_STAMP),
            ):
                with self.subTest(mode=mode, attempt=binding.attempt):
                    forwarded = _forwarded(document, stamp)
                    self.assertEqual(validate_report(child, mode, REVISION), "pass")
                    self.assertEqual(
                        live_checks._report(
                            _child_output(child),
                            mode,
                            REVISION,
                            0,
                            audit_window=ATTEMPT,
                            run=binding,
                        ),
                        forwarded,
                    )
                    self.assertEqual(
                        validate_report(forwarded, mode, REVISION, run=binding), "pass"
                    )
                    with self.assertRaises(ValueError):
                        live_checks._report(
                            _child_output(forwarded),
                            mode,
                            REVISION,
                            0,
                            audit_window=ATTEMPT,
                            run=binding,
                        )

    def test_adapter_does_not_export_impossible_evidence_even_with_exit_zero(self) -> None:
        document = _document("audit", observations=OBSERVED)
        valid = _encode(document)
        forwarded = _forwarded(document)
        impossible = OBSERVED | {"prefixes": 7, "matching_paths": 12, "snapshot_rows": 11}
        bad = _encode(_document("audit", observations=impossible))
        with TemporaryDirectory() as directory:
            for case, raw, window, expected in (
                ("valid", valid, ATTEMPT, 0),
                ("impossible", bad, ATTEMPT, 2),
                (
                    "outside worker lifetime",
                    valid,
                    EvaluationWindow(
                        EVALUATED + timedelta(seconds=3), EVALUATED + timedelta(seconds=4)
                    ),
                    2,
                ),
            ):
                output = Path(directory) / case
                with (
                    self.subTest(case=case),
                    patch.object(
                        live_checks, "_capture", return_value=(_child_output(raw), 0, window)
                    ),
                    redirect_stdout(StringIO()) as stdout,
                    redirect_stderr(StringIO()) as stderr,
                ):
                    status = live_checks._check(
                        "audit", REVISION, output, live_checks._Cancellation(), run=BINDING
                    )
                    self.assertEqual(status, expected)
                    self.assertEqual(stdout.getvalue(), forwarded + "\n" if expected == 0 else "")
                    self.assertEqual(
                        stderr.getvalue(),
                        "" if expected == 0 else "ERROR: audit returned no valid report\n",
                    )
                    if expected == 0:
                        self.assertEqual(output.read_text(encoding="ascii"), f"audit={forwarded}\n")
                    else:
                        self.assertFalse(output.exists())

    def test_adapter_requires_a_forward_clock_window_for_observed_routing(self) -> None:
        raw = _encode(_document("audit", observations=OBSERVED))
        self.assertEqual(validate_report(raw, "audit", REVISION), "pass")
        frame = _child_output(raw)
        skew = timedelta(seconds=2)
        for window, valid in (
            (None, False),
            (EvaluationWindow(EVALUATED + TICK, EVALUATED - TICK), False),
            (EvaluationWindow(EVALUATED + skew, EVALUATED + 2 * skew), True),
            (EvaluationWindow(EVALUATED + skew + TICK, EVALUATED + 2 * skew), False),
            (EvaluationWindow(EVALUATED - 2 * skew, EVALUATED - skew), True),
            (EvaluationWindow(EVALUATED - 2 * skew, EVALUATED - skew - TICK), False),
        ):
            with self.subTest(window=window):
                if valid:
                    self.assertEqual(
                        live_checks._report(frame, "audit", REVISION, 0, audit_window=window),
                        raw,
                    )
                else:
                    with self.assertRaises(ValueError):
                        live_checks._report(frame, "audit", REVISION, 0, audit_window=window)
